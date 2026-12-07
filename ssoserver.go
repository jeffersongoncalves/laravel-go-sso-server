// Package ssoserver is an SSO server (identity provider) for Laravel for Go, the counterpart of
// laravel-go-sso-client: OAuth2 authorization code + PKCE, RS256 access tokens signed with
// rotating keys published as JWKS, HMAC-signed userinfo, and single logout webhooks.
package ssoserver

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/httpclient"
	"go.laravel.com/middleware"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

// Claims are claims about a user (name, email, email_verified...).
type Claims = map[string]any

// ClaimsFunc returns the claims a client gets about a user, or nil when the user no longer
// exists. sub is added by the server.
type ClaimsFunc func(ctx context.Context, userID string, client *Client) (Claims, error)

// TimestampHeader and SignatureHeader sign userinfo responses and webhooks.
const (
	TimestampHeader = "X-SSO-Timestamp"
	SignatureHeader = "X-SSO-Signature"
)

// ErrNoSigningKey is returned when no signing key exists yet (run sso-server:keys).
var ErrNoSigningKey = errors.New("ssoserver: no signing key found, run sso-server:keys")

// Config holds the package settings.
type Config struct {
	// Issuer is SSO_SERVER_ISSUER, default APP_URL.
	Issuer string
	// Prefix is SSO_SERVER_PREFIX, default sso.
	Prefix string
	// CodeTTL is the authorization code lifetime.
	CodeTTL time.Duration
	// TokenTTL is the access token lifetime.
	TokenTTL time.Duration
	// KeysPath is SSO_SERVER_KEYS_PATH, default storage/sso-server.
	KeysPath string
	// Keep is how many signing keys (current + previous) survive a rotation.
	Keep int
	// SLOTimeout is the timeout of single logout webhook calls.
	SLOTimeout time.Duration
}

// DefaultConfig is the config without env vars.
func DefaultConfig() Config {
	return Config{Prefix: "sso", CodeTTL: time.Minute, TokenTTL: time.Hour, KeysPath: "storage/sso-server",
		Keep: 2, SLOTimeout: 10 * time.Second}
}

// Client is a registered client application.
type Client struct {
	ID            int64
	Name          string
	ClientID      string                  `db:"client_id"`
	ClientSecret  crypt.Encrypted[string] `json:"-"`
	RedirectURI   string                  `db:"redirect_uri"`
	SLOWebhookURL *string                 `db:"slo_webhook_url"`
	IsActive      bool
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

func (Client) TableName() string { return "sso_clients" }

// SecretMatches is a constant-time secret check.
func (c *Client) SecretMatches(secret string) bool { return same(c.ClientSecret.Value, secret) }

// ActiveSession is an access token issued to a client for a user; deleting it revokes the token.
type ActiveSession struct {
	ID               int64
	ClientID         int64 `db:"client_id"`
	UserID           string
	SessionTokenHash string
	ExpiresAt        time.Time
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

func (ActiveSession) TableName() string { return "sso_active_sessions" }

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func sha256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Sign returns the X-SSO-Timestamp and X-SSO-Signature (hex HMAC-SHA256 of "timestamp.body")
// header values.
func Sign(body []byte, secret string) (timestamp, signature string) {
	timestamp = strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + "."))
	mac.Write(body)
	return timestamp, hex.EncodeToString(mac.Sum(nil))
}

// Server is the package.
type Server struct {
	claims    ClaimsFunc
	configure []func(cfg *Config)
	config    Config
}

// New returns the package. claims maps a user to the claims clients get; configure runs after
// the env vars.
func New(claims ClaimsFunc, configure ...func(cfg *Config)) *Server {
	cfg := DefaultConfig()
	for _, c := range configure {
		c(&cfg)
	}
	return &Server{claims: claims, configure: configure, config: cfg}
}

// From resolves the registered service.
func From(ctx context.Context) *Server { return laravel.ServicesOf[*Server](ctx) }

// Config returns the settings in use.
func (s *Server) Config() Config { return s.config }

// Register reads SSO_SERVER_*, adds the migration, the commands and the routes:
// GET /sso/authorize (behind auth.Authenticate) and GET /sso/logout in the web group;
// POST /sso/token, GET /sso/userinfo and GET /.well-known/jwks.json outside it, 60 requests per
// minute.
func (s *Server) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := DefaultConfig()
	cfg.Issuer = strings.TrimRight(env.String("SSO_SERVER_ISSUER", app.Config().App.URL), "/")
	cfg.Prefix = env.String("SSO_SERVER_PREFIX", cfg.Prefix)
	cfg.KeysPath = env.String("SSO_SERVER_KEYS_PATH", cfg.KeysPath)
	for _, c := range s.configure {
		c(&cfg)
	}
	s.config = cfg
	app.Services(s)
	app.Migrations(Migrations...)
	app.Commands(&CreateClientCommand{}, &KeysCommand{}, &PruneCommand{})
	prefix := "/" + strings.Trim(cfg.Prefix, "/")
	app.Web(func(route *routing.Router, _ *config.Config) {
		route.Middleware(auth.Authenticate{}).Get(prefix+"/authorize", s.authorize).Name("sso-server.authorize")
		route.Get(prefix+"/logout", s.logout).Name("sso-server.logout")
	})
	app.Bare(func(route *routing.Router, _ *config.Config) {
		throttle := middleware.ThrottlePerMinute(60).WithBucket("sso-server")
		route.Middleware(throttle).Post(prefix+"/token", s.token).Name("sso-server.token")
		route.Middleware(throttle).Get(prefix+"/userinfo", s.userinfo).Name("sso-server.userinfo")
		route.Middleware(throttle).Get("/.well-known/jwks.json", s.jwksEndpoint).Name("sso-server.jwks")
	})
	return nil
}

// ---- Keys ----

// GenerateKeyPair creates a new RSA-2048 signing key (it becomes current) and prunes keys beyond
// keep (0 = Config.Keep). Returns its kid.
func (s *Server) GenerateKeyPair(keep int) (string, error) {
	if err := os.MkdirAll(s.config.KeysPath, 0o700); err != nil {
		return "", err
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	kid := fmt.Sprintf("%s%06d-%s", now.Format("20060102150405"), now.Nanosecond()/1000, strings.ToLower(rand.Text()[:6]))
	if err := os.WriteFile(filepath.Join(s.config.KeysPath, kid+".der"), x509.MarshalPKCS1PrivateKey(key), 0o600); err != nil {
		return "", err
	}
	kids, err := s.kids()
	if err != nil {
		return "", err
	}
	if keep <= 0 {
		keep = max(s.config.Keep, 1)
	}
	for _, old := range kids[:max(len(kids)-keep, 0)] {
		if err := os.Remove(filepath.Join(s.config.KeysPath, old+".der")); err != nil {
			return "", err
		}
	}
	return kid, nil
}

// kids are the key ids, oldest first (the last one signs).
func (s *Server) kids() ([]string, error) {
	entries, err := os.ReadDir(s.config.KeysPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var kids []string
	for _, entry := range entries {
		if kid, ok := strings.CutSuffix(entry.Name(), ".der"); ok && !entry.IsDir() {
			kids = append(kids, kid)
		}
	}
	slices.Sort(kids)
	return kids, nil
}

func (s *Server) load(kid string) (*rsa.PrivateKey, error) {
	der, err := os.ReadFile(filepath.Join(s.config.KeysPath, kid+".der"))
	if err != nil {
		return nil, err
	}
	return x509.ParsePKCS1PrivateKey(der)
}

// JWKS is the public keys as a JWKS document.
func (s *Server) JWKS() (map[string]any, error) {
	kids, err := s.kids()
	if err != nil {
		return nil, err
	}
	keys := []map[string]any{}
	for _, kid := range kids {
		key, err := s.load(kid)
		if err != nil {
			return nil, err
		}
		keys = append(keys, map[string]any{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
			"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())})
	}
	return map[string]any{"keys": keys}, nil
}

func (s *Server) encodeJWT(claims Claims) (string, error) {
	kids, err := s.kids()
	if err != nil {
		return "", err
	}
	if len(kids) == 0 {
		return "", ErrNoSigningKey
	}
	kid := kids[len(kids)-1]
	key, err := s.load(kid)
	if err != nil {
		return "", err
	}
	header, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := b64(header) + "." + b64(payload)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return input + "." + b64(signature), nil
}

// VerifiedClaims returns the claims of a token this server signed (signature and issuer checked;
// expiry is not), or nil.
func (s *Server) VerifiedClaims(token string) Claims {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	var head struct{ Alg, Kid string }
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(header, &head) != nil || head.Alg != "RS256" || head.Kid == "" {
		return nil
	}
	if kids, err := s.kids(); err != nil || !slices.Contains(kids, head.Kid) {
		return nil
	}
	key, err := s.load(head.Kid)
	signature, sigErr := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || sigErr != nil {
		return nil
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature) != nil {
		return nil
	}
	var claims Claims
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(payload, &claims) != nil || claims["iss"] != s.config.Issuer {
		return nil
	}
	return claims
}

// ---- Codes and tokens ----

type codePayload struct {
	ClientID      int64  `json:"client_id"`
	UserID        string `json:"user_id"`
	CodeChallenge string `json:"code_challenge"`
	RedirectURI   string `json:"redirect_uri"`
}

func codeKey(code string) string { return "sso-server:code:" + sha256Hex(code) }

// IssueCode issues a one-time authorization code for this client, user and PKCE challenge.
func (s *Server) IssueCode(ctx context.Context, client *Client, userID, challenge, redirectURI string) (string, error) {
	code := rand.Text() + rand.Text()
	payload := codePayload{ClientID: client.ID, UserID: userID, CodeChallenge: challenge, RedirectURI: redirectURI}
	return code, cache.Put(ctx, codeKey(code), payload, s.config.CodeTTL)
}

// consumeCode uses up a code (any attempt burns it) and returns its payload.
func (s *Server) consumeCode(ctx context.Context, code string) (*codePayload, error) {
	key := codeKey(code)
	fresh, err := cache.Add(ctx, key+":used", true, s.config.CodeTTL)
	if err != nil || !fresh {
		return nil, err
	}
	payload, ok, err := cache.Pull[codePayload](ctx, key)
	if err != nil || !ok {
		return nil, err
	}
	return &payload, nil
}

// VerifyPKCE reports base64url(sha256(verifier)) == challenge, in constant time.
func VerifyPKCE(verifier, challenge string) bool {
	sum := sha256.Sum256([]byte(verifier))
	return same(b64(sum[:]), challenge)
}

// IssueAccessToken signs an access token for the user and records it as an active session.
func (s *Server) IssueAccessToken(ctx context.Context, client *Client, userID string, claims Claims) (map[string]any, error) {
	now := time.Now()
	exp := now.Add(s.config.TokenTTL)
	if claims == nil {
		claims = Claims{}
	}
	jti := rand.Text()
	for name, value := range map[string]any{"iss": s.config.Issuer, "sub": userID, "aud": client.ClientID,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": exp.Unix(), "jti": jti} {
		claims[name] = value
	}
	token, err := s.encodeJWT(claims)
	if err != nil {
		return nil, err
	}
	err = model.Create(ctx, &ActiveSession{ClientID: client.ID, UserID: userID, SessionTokenHash: sha256Hex(token),
		ExpiresAt: time.Unix(exp.Unix(), 0)})
	if err != nil {
		return nil, err
	}
	return map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": int(s.config.TokenTTL.Seconds())}, nil
}

// ValidateAccessToken returns the claims of a valid token (signed here, not expired, not
// revoked), or nil.
func (s *Server) ValidateAccessToken(ctx context.Context, token string) (Claims, error) {
	claims := s.VerifiedClaims(token)
	if exp, ok := claims["exp"].(float64); !ok || int64(exp) < time.Now().Unix() {
		return nil, nil
	}
	alive, err := model.Query[ActiveSession]().WhereEq("session_token_hash", sha256Hex(token)).
		WhereGt("expires_at", time.Now()).Count(ctx)
	if err != nil || alive == 0 {
		return nil, err
	}
	return claims, nil
}

// FindActiveClient returns an active client by its public client_id, or nil.
func FindActiveClient(ctx context.Context, clientID string) (*Client, error) {
	client, err := model.Query[Client]().WhereEq("client_id", clientID).WhereEq("is_active", true).First(ctx)
	if db.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &client, nil
}

// LogoutUser revokes every token of the user and calls the single logout webhook of each other
// client the user is signed in to (not initiator, which started the logout). Webhook failures are
// logged, not returned.
func (s *Server) LogoutUser(ctx context.Context, userID string, initiator *Client) error {
	sessions, err := model.Query[ActiveSession]().WhereEq("user_id", userID).Get(ctx)
	if err != nil || len(sessions) == 0 {
		return err
	}
	var clientIDs []int64
	for _, session := range sessions {
		if !slices.Contains(clientIDs, session.ClientID) {
			clientIDs = append(clientIDs, session.ClientID)
		}
	}
	if _, err := model.Query[ActiveSession]().WhereEq("user_id", userID).Delete(ctx); err != nil {
		return err
	}
	clients, err := model.Query[Client]().WhereIn("id", clientIDs).Get(ctx)
	if err != nil {
		return err
	}
	// ponytail: webhooks run inline, one after another; queue them when clients are many or slow.
	for _, client := range clients {
		if client.SLOWebhookURL == nil || *client.SLOWebhookURL == "" || !client.IsActive ||
			initiator != nil && initiator.ID == client.ID {
			continue
		}
		body, _ := json.Marshal(map[string]any{"event": "logout", "sub": userID, "aud": client.ClientID,
			"iat": time.Now().Unix(), "jti": rand.Text()})
		timestamp, signature := Sign(body, client.ClientSecret.Value)
		res, err := httpclient.Timeout(s.config.SLOTimeout).Header(TimestampHeader, timestamp).
			Header(SignatureHeader, signature).Body(body, "application/json").Post(ctx, *client.SLOWebhookURL)
		switch {
		case err != nil:
			slog.WarnContext(ctx, "SSO single logout webhook failed", "client", client.ClientID, "error", err)
		case res.Failed():
			slog.WarnContext(ctx, "SSO single logout webhook failed", "client", client.ClientID, "status", res.Status)
		}
	}
	return nil
}

// CreateClient registers a client with a random client_id and a 64-character secret.
func CreateClient(ctx context.Context, name, redirectURI, slo string) (*Client, error) {
	check := []string{redirectURI}
	if slo != "" {
		check = append(check, slo)
	}
	for _, u := range check {
		if scheme, _, ok := origin(u); !ok || scheme != "http" && scheme != "https" {
			return nil, &web.Error{Status: http.StatusUnprocessableEntity, Message: "Invalid URL: " + u}
		}
	}
	client := Client{Name: name, ClientID: rand.Text(), ClientSecret: crypt.NewEncrypted(rand.Text() + rand.Text() + rand.Text()[:12]),
		RedirectURI: redirectURI, IsActive: true}
	if slo != "" {
		client.SLOWebhookURL = &slo
	}
	return &client, model.Create(ctx, &client)
}

// ---- Handlers ----

func badRequest(message string) *web.Response {
	return web.Fail(&web.Error{Status: http.StatusBadRequest, Message: message})
}

func withQuery(u string, values url.Values) string {
	separator := "?"
	if strings.Contains(u, "?") {
		separator = "&"
	}
	return u + separator + values.Encode()
}

func base64url(s string) bool {
	return strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") == ""
}

// authorize checks the client, its exact redirect URI and the PKCE challenge, then sends the
// browser back with a one-time code. Invalid requests are a 400, never a redirect to an
// unverified URI.
func (s *Server) authorize(r *web.Request) *web.Response {
	q := r.URL.Query()
	if kind := q.Get("response_type"); kind != "" && kind != "code" {
		return badRequest("invalid_request: response_type must be code.")
	}
	clientID, redirectURI, state, challenge := q.Get("client_id"), q.Get("redirect_uri"), q.Get("state"), q.Get("code_challenge")
	if clientID == "" || redirectURI == "" || state == "" || challenge == "" {
		return badRequest("invalid_request: missing parameter.")
	}
	if len(state) < 16 || len(state) > 255 {
		return badRequest("invalid_request: state must be 16 to 255 characters.")
	}
	if len(challenge) != 43 || !base64url(challenge) {
		return badRequest("invalid_request: code_challenge must be base64url(sha256(verifier)).")
	}
	if q.Get("code_challenge_method") != "S256" {
		return badRequest("invalid_request: code_challenge_method must be S256.")
	}
	client, err := FindActiveClient(r, clientID)
	if err != nil {
		return web.Fail(err)
	}
	if client == nil {
		return badRequest("invalid_client")
	}
	if !same(client.RedirectURI, redirectURI) {
		return badRequest("invalid_redirect_uri")
	}
	code, err := s.IssueCode(r, client, auth.ID(r), challenge, redirectURI)
	if err != nil {
		return web.Fail(err)
	}
	return web.Redirect(withQuery(client.RedirectURI, url.Values{"code": {code}, "state": {state}}))
}

func oauthError(status int, code, description string) *web.Response {
	res := web.JSON(map[string]string{"error": code, "error_description": description})
	res.Status = status
	return res
}

// token authenticates the client, burns the code, checks client, redirect URI and PKCE, then
// issues an RS256 access token.
func (s *Server) token(r *web.Request) *web.Response {
	r.Body = http.MaxBytesReader(nil, r.Body, 16<<10)
	if r.ParseForm() != nil {
		return oauthError(http.StatusBadRequest, "invalid_request", "Missing or invalid parameter.")
	}
	form := r.PostForm
	clientID, secret, code, redirectURI, verifier := form.Get("client_id"), form.Get("client_secret"),
		form.Get("code"), form.Get("redirect_uri"), form.Get("code_verifier")
	if form.Get("grant_type") != "authorization_code" || clientID == "" || secret == "" || code == "" ||
		redirectURI == "" || verifier == "" {
		return oauthError(http.StatusBadRequest, "invalid_request", "Missing or invalid parameter.")
	}
	if len(verifier) < 43 || len(verifier) > 128 {
		return oauthError(http.StatusBadRequest, "invalid_request", "code_verifier must be 43 to 128 characters.")
	}

	// Burn the code first: any exchange attempt, valid or not, uses it up.
	payload, err := s.consumeCode(r, code)
	if err != nil {
		return web.Fail(err)
	}
	client, err := FindActiveClient(r, clientID)
	if err != nil {
		return web.Fail(err)
	}
	if client == nil || !client.SecretMatches(secret) {
		return oauthError(http.StatusUnauthorized, "invalid_client", "Client authentication failed.")
	}
	if payload == nil || payload.ClientID != client.ID || !same(payload.RedirectURI, redirectURI) ||
		!VerifyPKCE(verifier, payload.CodeChallenge) {
		return oauthError(http.StatusBadRequest, "invalid_grant", "The authorization code is invalid, expired or already used.")
	}
	claims, err := s.claims(r, payload.UserID, client)
	if err != nil {
		return web.Fail(err)
	}
	if claims == nil {
		return oauthError(http.StatusBadRequest, "invalid_grant", "The user no longer exists.")
	}
	issued, err := s.IssueAccessToken(r, client, payload.UserID, claims)
	if err != nil {
		return web.Fail(err)
	}
	res := web.JSON(issued)
	res.Header.Set("Cache-Control", "no-store")
	res.Header.Set("Pragma", "no-cache")
	return res
}

// userinfo returns fresh claims for a Bearer token, signed with the client secret.
func (s *Server) userinfo(r *web.Request) *web.Response {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	claims, err := s.ValidateAccessToken(r, strings.TrimSpace(token))
	if err != nil {
		return web.Fail(err)
	}
	var client *Client
	var found Claims
	sub, _ := claims["sub"].(string)
	if aud, ok := claims["aud"].(string); ok {
		if client, err = FindActiveClient(r, aud); err != nil {
			return web.Fail(err)
		}
	}
	if client != nil {
		if found, err = s.claims(r, sub, client); err != nil {
			return web.Fail(err)
		}
	}
	if found == nil {
		res := oauthError(http.StatusUnauthorized, "invalid_token", "The access token is invalid.")
		res.Header.Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		return res
	}
	found["sub"] = sub
	body, err := json.Marshal(found)
	if err != nil {
		return web.Fail(err)
	}
	timestamp, signature := Sign(body, client.ClientSecret.Value)
	res := web.Text(string(body))
	res.Header.Set("Content-Type", "application/json")
	res.Header.Set("Cache-Control", "no-store")
	res.Header.Set(TimestampHeader, timestamp)
	res.Header.Set(SignatureHeader, signature)
	return res
}

func (s *Server) jwksEndpoint(*web.Request) *web.Response {
	keys, err := s.JWKS()
	if err != nil {
		return web.Fail(err)
	}
	res := web.JSON(keys)
	res.Header.Set("Cache-Control", "public, max-age=300")
	return res
}

func origin(raw string) (scheme, host string, ok bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", "", false
	}
	return strings.ToLower(u.Scheme), strings.ToLower(u.Host), true
}

// logout is the client-initiated logout. token_hint must be a token this server issued to that
// client (expired is fine); the user's tokens are revoked, the other clients get a webhook, and
// the server session ends when it belongs to the same user.
func (s *Server) logout(r *web.Request) *web.Response {
	q := r.URL.Query()
	clientID, hint := q.Get("client_id"), q.Get("token_hint")
	if clientID == "" || hint == "" {
		return badRequest("invalid_request: missing parameter.")
	}
	client, err := FindActiveClient(r, clientID)
	if err != nil {
		return web.Fail(err)
	}
	var claims Claims
	if client != nil {
		claims = s.VerifiedClaims(hint)
	}
	if claims == nil || claims["aud"] != client.ClientID {
		return badRequest("invalid_token_hint")
	}
	redirect := q.Get("post_logout_redirect_uri")
	if redirect != "" {
		scheme, host, ok := origin(redirect)
		wantScheme, wantHost, _ := origin(client.RedirectURI)
		if !ok || scheme != wantScheme || host != wantHost {
			return badRequest("invalid_post_logout_redirect_uri")
		}
	}
	sub, _ := claims["sub"].(string)
	if err := s.LogoutUser(r, sub, client); err != nil {
		return web.Fail(err)
	}
	// Never log out a different person who shares this browser.
	if auth.ID(r) == sub && sub != "" {
		if err := auth.Logout(r); err != nil {
			return web.Fail(err)
		}
	}
	switch {
	case redirect == "":
		return web.Redirect("/")
	case q.Get("state") != "":
		return web.Redirect(withQuery(redirect, url.Values{"state": {q.Get("state")}}))
	}
	return web.Redirect(redirect)
}
