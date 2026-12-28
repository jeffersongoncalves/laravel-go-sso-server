package ssoserver_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/schema"

	ssoserver "github.com/jeffersongoncalves/laravel-go-sso-server"
)

type User struct {
	ID            int64
	Name          string
	Email         string
	Password      string  `json:"-"`
	RememberToken *string `json:"-"`
}

func (u User) AuthIdentifier() string    { return strconv.FormatInt(u.ID, 10) }
func (u User) AuthPassword() string      { return u.Password }
func (u User) AuthRememberToken() string { return "" }

func claims(ctx context.Context, userID string, _ *ssoserver.Client) (ssoserver.Claims, error) {
	user, err := model.Query[User]().Find(ctx, userID)
	if db.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return ssoserver.Claims{"name": user.Name, "email": user.Email, "email_verified": true}, nil
}

const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-and-some-more-bytes"

func challenge() string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type fixture struct {
	client     *laraveltest.Client
	ctx        context.Context
	user       *User
	shop, blog *ssoserver.Client
}

func newApp(t *testing.T) fixture {
	t.Helper()
	client := laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{ssoserver.New(claims)},
		Migrations: []db.Migration{{Name: "0001_create_users_table", Run: func(ctx context.Context) error {
			return schema.Create(ctx, "users", func(t *schema.Blueprint) {
				t.ID()
				t.String("name")
				t.String("email")
				t.String("password").Nullable()
				t.RememberToken()
			})
		}}},
		Middleware: func(m *laravel.Middleware, _ *config.Config) { m.Web.Append(auth.Session[User]{}) },
	}, laraveltest.Env(map[string]string{
		"APP_URL":              "https://id.test",
		"DATABASE_URL":         "sqlite::memory:",
		"SSO_SERVER_KEYS_PATH": t.TempDir(),
	}), laraveltest.RefreshDatabase)
	ctx := client.Context()
	if _, err := ssoserver.From(ctx).GenerateKeyPair(0); err != nil {
		t.Fatal(err)
	}
	user := &User{Name: "Taylor", Email: "taylor@laravel.com"}
	if err := model.Create(ctx, user); err != nil {
		t.Fatal(err)
	}
	shop, err := ssoserver.CreateClient(ctx, "Shop", "https://shop.test/sso/callback", "https://shop.test/sso/slo-webhook")
	if err != nil {
		t.Fatal(err)
	}
	blog, err := ssoserver.CreateClient(ctx, "Blog", "https://blog.test/sso/callback", "https://blog.test/sso/slo-webhook")
	if err != nil {
		t.Fatal(err)
	}
	return fixture{client, ctx, user, shop, blog}
}

func authorizeURL(client *ssoserver.Client, redirectURI string) string {
	return "/sso/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {client.ClientID}, "redirect_uri": {redirectURI},
		"state": {"state-0123456789abcdef"}, "code_challenge": {challenge()}, "code_challenge_method": {"S256"},
	}.Encode()
}

func tokenForm(client *ssoserver.Client, code string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "client_id": {client.ClientID},
		"client_secret": {client.ClientSecret.Value}, "code": {code}, "redirect_uri": {client.RedirectURI},
		"code_verifier": {verifier}}
}

func (f fixture) code(t *testing.T, client *ssoserver.Client) string {
	t.Helper()
	res := f.client.ActingAs(f.user).Get(authorizeURL(client, client.RedirectURI))
	location, err := url.Parse(res.Header.Get("Location"))
	if err != nil || res.Status != 302 || !strings.HasPrefix(location.String(), client.RedirectURI+"?") ||
		location.Query().Get("state") != "state-0123456789abcdef" {
		t.Fatalf("authorize = %d %q %s", res.Status, res.Header.Get("Location"), res.Body)
	}
	return location.Query().Get("code")
}

func (f fixture) login(t *testing.T, client *ssoserver.Client) string {
	t.Helper()
	code := f.code(t, client)
	res := f.client.Post("/sso/token", tokenForm(client, code)).AssertOK().AssertHeader("Cache-Control", "no-store")
	var body struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if err := json.Unmarshal([]byte(res.Body), &body); err != nil || body.TokenType != "Bearer" {
		t.Fatalf("token = %s", res.Body)
	}
	// The code is single use.
	f.client.Post("/sso/token", tokenForm(client, code)).AssertStatus(400).AssertSee("invalid_grant")
	return body.AccessToken
}

func TestKeysRotateAndArePublished(t *testing.T) {
	f := newApp(t)
	server := ssoserver.From(f.ctx)
	for range 2 {
		if _, err := server.GenerateKeyPair(0); err != nil {
			t.Fatal(err)
		}
	}
	keys, err := server.JWKS()
	if list := keys["keys"].([]map[string]any); err != nil || len(list) != 2 || list[0]["alg"] != "RS256" || list[0]["e"] != "AQAB" {
		t.Errorf("JWKS = %v, %v (pruned to keep 2)", keys, err)
	}
	f.client.Get("/.well-known/jwks.json").AssertOK().AssertSee(`"kty":"RSA"`)
}

func TestAuthorizationCodeFlowWithPKCE(t *testing.T) {
	f := newApp(t)
	token := f.login(t, f.shop)

	claims := ssoserver.From(f.ctx).VerifiedClaims(token)
	if claims == nil || claims["iss"] != "https://id.test" || claims["aud"] != f.shop.ClientID ||
		claims["sub"] != strconv.FormatInt(f.user.ID, 10) || claims["email"] != "taylor@laravel.com" {
		t.Fatalf("claims = %v", claims)
	}

	info := f.client.WithHeader("Authorization", "Bearer "+token).Get("/sso/userinfo").AssertOK()
	mac := hmac.New(sha256.New, []byte(f.shop.ClientSecret.Value))
	mac.Write([]byte(info.Header.Get(ssoserver.TimestampHeader) + "." + info.Body))
	if info.Header.Get(ssoserver.SignatureHeader) != hex.EncodeToString(mac.Sum(nil)) {
		t.Error("userinfo signature")
	}
	var body map[string]any
	if json.Unmarshal([]byte(info.Body), &body) != nil || body["sub"] != fmt.Sprint(f.user.ID) {
		t.Errorf("userinfo = %s", info.Body)
	}
	f.client.WithHeader("Authorization", "Bearer not-a-token").Get("/sso/userinfo").AssertStatus(401)
}

func TestBadRequestsAreRefusedWithoutRedirecting(t *testing.T) {
	f := newApp(t)
	f.client.ActingAs(f.user).Get(authorizeURL(f.shop, "https://evil.test/callback")).AssertStatus(400)

	code := f.code(t, f.shop)
	form := tokenForm(f.shop, code)
	form.Set("code_verifier", "wrong-verifier-wrong-verifier-wrong-verifier-wrong")
	f.client.Post("/sso/token", form).AssertStatus(400).AssertSee("invalid_grant")

	form = tokenForm(f.shop, f.code(t, f.shop))
	form.Set("client_secret", "nope")
	f.client.Post("/sso/token", form).AssertStatus(401).AssertSee("invalid_client")
}

func TestLogoutRevokesTokensAndNotifiesTheOtherClients(t *testing.T) {
	f := newApp(t)
	fake := httpclienttest.New(f.client)
	shopToken := f.login(t, f.shop)
	f.login(t, f.blog)

	logout := "/sso/logout?" + url.Values{"client_id": {f.shop.ClientID}, "token_hint": {shopToken},
		"post_logout_redirect_uri": {"https://shop.test/bye"}, "state": {"s"}}.Encode()
	f.client.ActingAs(f.user).Get(logout).AssertRedirect("https://shop.test/bye?state=s")

	sent := fake.Sent()
	if len(sent) != 1 || sent[0].URL != "https://blog.test/sso/slo-webhook" || sent[0].Header.Get(ssoserver.SignatureHeader) == "" {
		t.Fatalf("webhooks = %+v, only the other client is notified", sent)
	}
	var body map[string]any
	if json.Unmarshal(sent[0].Body, &body) != nil || body["event"] != "logout" || body["aud"] != f.blog.ClientID {
		t.Errorf("webhook body = %s", sent[0].Body)
	}
	if n, _ := model.Query[ssoserver.ActiveSession]().Count(f.ctx); n != 0 {
		t.Errorf("sessions = %d", n)
	}
	f.client.WithHeader("Authorization", "Bearer "+shopToken).Get("/sso/userinfo").AssertStatus(401)

	f.client.ActingAs(f.user).Get(strings.Replace(logout, "shop.test%2Fbye", "evil.test%2Fbye", 1)).AssertStatus(400)
}
