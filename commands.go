package ssoserver

import (
	"context"
	"flag"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/console"
	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/schema"
)

// CreateClientCommand is sso-server:client <name> <redirect_uri> [--slo <url>].
type CreateClientCommand struct{ slo string }

func (*CreateClientCommand) Name() string        { return "sso-server:client" }
func (*CreateClientCommand) Description() string { return "Register an SSO client application" }
func (c *CreateClientCommand) Flags(flags *flag.FlagSet) {
	flags.StringVar(&c.slo, "slo", "", "Single logout webhook URL of the client (https://app.test/sso/slo-webhook)")
}
func (*CreateClientCommand) Arguments() []laravel.Argument {
	return []laravel.Argument{
		{Name: "NAME", Description: "The client's name", Required: true},
		{Name: "REDIRECT_URI", Description: "The client's callback URL", Required: true},
	}
}
func (c *CreateClientCommand) Run(ctx context.Context, out *console.Console) error {
	client, err := CreateClient(ctx, out.Args[0], out.Args[1], c.slo)
	if err != nil {
		return err
	}
	out.Success("SSO client created. Store the secret on the client app (SSO_CLIENT_SECRET).")
	out.Line("SSO_CLIENT_ID=" + client.ClientID)
	out.Line("SSO_CLIENT_SECRET=" + client.ClientSecret.Value)
	return nil
}

// KeysCommand is sso-server:keys [--keep N]: rotate the signing key.
type KeysCommand struct{ keep int }

func (*KeysCommand) Name() string { return "sso-server:keys" }
func (*KeysCommand) Description() string {
	return "Generate a new SSO signing key (older keys stay in the JWKS until pruned)"
}
func (c *KeysCommand) Flags(flags *flag.FlagSet) {
	flags.IntVar(&c.keep, "keep", 0, "Signing keys to keep, default 2")
}
func (c *KeysCommand) Run(ctx context.Context, out *console.Console) error {
	kid, err := From(ctx).GenerateKeyPair(c.keep)
	if err != nil {
		return err
	}
	out.Successf("New signing key: %s. Older keys stay in the JWKS until pruned.", kid)
	return nil
}

// PruneCommand is sso-server:prune [--hours 24]: delete sessions expired longer ago than that.
type PruneCommand struct{ hours int }

func (*PruneCommand) Name() string        { return "sso-server:prune" }
func (*PruneCommand) Description() string { return "Delete expired SSO active sessions" }
func (c *PruneCommand) Flags(flags *flag.FlagSet) {
	flags.IntVar(&c.hours, "hours", 24, "Delete sessions expired longer ago than this")
}
func (c *PruneCommand) Run(ctx context.Context, out *console.Console) error {
	cutoff := time.Now().Add(-time.Duration(c.hours) * time.Hour)
	count, err := model.Query[ActiveSession]().WhereLt("expires_at", cutoff).Delete(ctx)
	if err != nil {
		return err
	}
	out.Successf("Pruned %d expired SSO session(s).", count)
	return nil
}

// Migrations creates sso_clients and sso_active_sessions; Register adds them.
var Migrations = []db.Migration{
	{Name: "2026_12_07_000000_create_sso_server_tables", Run: func(ctx context.Context) error {
		err := schema.Create(ctx, "sso_clients", func(t *schema.Blueprint) {
			t.ID()
			t.String("name")
			t.String("client_id").Unique()
			// Encrypted, not hashed: the server signs userinfo and webhooks with the plain secret.
			t.Text("client_secret")
			t.String("redirect_uri").Length(2048)
			t.String("slo_webhook_url").Length(2048).Nullable()
			t.Boolean("is_active").Default(true).Index()
			t.Timestamps()
		})
		if err != nil {
			return err
		}
		return schema.Create(ctx, "sso_active_sessions", func(t *schema.Blueprint) {
			t.ID()
			t.ForeignID("client_id").References("sso_clients").CascadeOnDelete()
			// A string, so integer, UUID and ULID user keys all fit.
			t.String("user_id").Index()
			t.String("session_token_hash").Length(64).Unique()
			t.Timestamp("expires_at").Index()
			t.Timestamps()
		})
	}},
}
