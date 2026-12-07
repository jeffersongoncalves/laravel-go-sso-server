![Laravel Go SSO Server](banners/laravel-go-sso-server.png)

# Laravel Go SSO Server

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-sso-server?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-sso-server/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-sso-server/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-sso-server/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-sso-server?style=flat-square)](LICENSE.md)

SSO server (identity provider) for [Laravel for Go](https://go.laravel.com), the counterpart of [laravel-go-sso-client](https://github.com/jeffersongoncalves/laravel-go-sso-client):

- OAuth2 authorization code flow with PKCE (S256 only, exact redirect URI match, single-use codes);
- RS256 access tokens signed with rotating keys, published as JWKS;
- HMAC-signed userinfo (fresh claims on every call, revoked tokens refused);
- single logout: client-initiated logout revokes the user's tokens and calls the signed webhook of every other client they're signed in to.

Go port of [jeffersongoncalves/laravel-sso-server](https://github.com/jeffersongoncalves/laravel-sso-server).

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-sso-server
```

```go
import ssoserver "github.com/jeffersongoncalves/laravel-go-sso-server"

func claims(ctx context.Context, userID string, client *ssoserver.Client) (ssoserver.Claims, error) {
	user, err := model.Query[models.User]().Find(ctx, userID)
	if db.IsNotFound(err) {
		return nil, nil // the user is gone: the token / userinfo request is refused
	}
	if err != nil {
		return nil, err
	}
	return ssoserver.Claims{"name": user.Name, "email": user.Email, "email_verified": user.EmailVerifiedAt != nil}, nil
}

laravel.Options{
	Packages:   []laravel.Package{ssoserver.New(claims)},
	Middleware: func(m *laravel.Middleware, cfg *config.Config) { m.Web.Append(auth.Session[models.User]{}) },
}
```

Then create a signing key and register clients:

```bash
./app migrate
./app sso-server:keys                     # rotate with the same command; --keep N (default 2)
./app sso-server:client Shop https://shop.test/sso/callback --slo https://shop.test/sso/slo-webhook
# SSO_CLIENT_ID=...
# SSO_CLIENT_SECRET=...
./app sso-server:prune --hours 24         # schedule it daily
```

## Routes

| Route | |
|---|---|
| `GET /sso/authorize` | Web group, behind `auth.Authenticate` (guests go to your `login` route and come back) |
| `POST /sso/token` | Form: `grant_type=authorization_code`, client credentials, code, redirect URI, `code_verifier` |
| `GET /sso/userinfo` | Bearer token; response signed with `X-SSO-Timestamp` / `X-SSO-Signature` |
| `GET /sso/logout` | `client_id`, `token_hint`, optional `post_logout_redirect_uri` (same origin as the client's redirect URI) and `state` |
| `GET /.well-known/jwks.json` | Public keys |

Token, userinfo and JWKS are outside the web group (no session, no CSRF) and throttled to 60 requests per minute. OAuth errors are JSON `{"error": ..., "error_description": ...}`.

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `SSO_SERVER_ISSUER` | `APP_URL` | `iss` of the tokens |
| `SSO_SERVER_PREFIX` | `sso` | Route prefix |
| `SSO_SERVER_KEYS_PATH` | `storage/sso-server` | RSA keys (PKCS#1 DER, mode 0600) |

Code TTL (1 min), token TTL (1 h), keys kept and webhook timeout are set in code: `ssoserver.New(claims, func(cfg *ssoserver.Config) { cfg.TokenTTL = 15 * time.Minute })`.

Client secrets are stored encrypted with `APP_KEY` (not hashed: the server signs userinfo and webhooks with them).

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
