package web_test

import (
	"context"
	"net/http"
	"net/url"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/tenancy"
)

// TestRolesInTokens (123ru7v3cje): with the roles scope the access token has
// the Member's Roles and Permissions for its Client; a change shows at the
// next refresh, and at once in introspection.
func TestRolesInTokens(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a, other := e.newAPI(t, true, false), e.newAPI(t, true, true)
	e.exec(t, `UPDATE clients SET allowed_scopes = allowed_scopes || '{roles}' WHERE client_id IN ($1, $2)`, a.id, other.id)

	var membership uuid.UUID
	roles := map[string]uuid.UUID{}
	define := func(ctx context.Context, tx pgx.Tx, c clients.Client, role, permission string) error {
		if _, err := clients.DeclarePermission(ctx, tx, c, permission, "", system); err != nil {
			return err
		}
		r, err := clients.DefineRole(ctx, tx, c, clients.NewRole{Name: role, Permissions: []string{permission}}, system)
		roles[role] = r.ID
		return err
	}
	if err := e.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		return define(context.Background(), tx, other.client, "elsewhere", "report:read")
	}); err != nil {
		t.Fatal(err)
	}
	assign := func(role string, on bool) {
		t.Helper()
		change := clients.UnassignRole
		if on {
			change = clients.AssignRole
		}
		e.inTenant(t, func(ctx context.Context, tx pgx.Tx) error {
			return change(ctx, tx, e.tenantID, membership, roles[role], system)
		})
	}
	e.inTenant(t, func(ctx context.Context, tx pgx.Tx) error {
		m, err := tenancy.GetMembership(ctx, tx, e.tenantID, e.acct.ID)
		if err != nil {
			return err
		}
		membership = m.ID
		if err := define(ctx, tx, a.client, "manager", "inventory:write"); err != nil {
			return err
		}
		return define(ctx, tx, a.client, "auditor", "inventory:read")
	})
	assign("manager", true)
	assign("elsewhere", true) // another audience: never in a's tokens

	b := e.browser(t)
	signInTo := func(a api, scope string) tokenResponse {
		t.Helper()
		ba := b.as(a.id)
		tr := ba.token(t, url.Values{
			"grant_type": {"authorization_code"}, "code": {ba.code(t, scope)},
			"redirect_uri": {redirectURI}, "code_verifier": {codeVerifier}, "client_secret": {a.secret},
		})
		if tr.status != http.StatusOK {
			t.Fatalf("sign in: %+v", tr)
		}
		return tr
	}
	signIn := func(scope string) tokenResponse { t.Helper(); return signInTo(a, scope) }
	tryRefresh := func(a api, rt, scope string) tokenResponse {
		t.Helper()
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_secret": {a.secret}}
		if scope != "" {
			form.Set("scope", scope)
		}
		return b.as(a.id).token(t, form)
	}
	refresh := func(rt, scope string) tokenResponse {
		t.Helper()
		tr := tryRefresh(a, rt, scope)
		if tr.status != http.StatusOK {
			t.Fatalf("refresh: %+v", tr)
		}
		return tr
	}
	check := func(what string, claims map[string]any, wantRoles, wantPermissions []any) {
		t.Helper()
		if !reflect.DeepEqual(claims["roles"], wantRoles) || !reflect.DeepEqual(claims["permissions"], wantPermissions) {
			t.Errorf("%s: roles = %v, permissions = %v; want %v, %v", what, claims["roles"], claims["permissions"], wantRoles, wantPermissions)
		}
	}
	introspected := func(tok string) map[string]any {
		t.Helper()
		status, body, _ := a.introspect(t, url.Values{"token": {tok}})
		if status != http.StatusOK || body["active"] != true {
			t.Fatalf("introspection = %d %v", status, body)
		}
		return body
	}
	absent := func(what string, claims map[string]any) {
		t.Helper()
		for _, k := range []string{"roles", "permissions"} {
			if v, ok := claims[k]; ok {
				t.Errorf("%s has %s = %v", what, k, v)
			}
		}
	}

	tr := signIn("openid roles offline_access")
	_, id := e.verify(t, tr.IDToken)
	_, at := e.verify(t, tr.AccessToken)
	check("code exchange", at, []any{"manager"}, []any{"inventory:write"})
	absent("the ID token", id)
	check("introspection", introspected(tr.AccessToken), []any{"manager"}, []any{"inventory:write"})

	assign("auditor", true)
	check("introspection after the change", introspected(tr.AccessToken), []any{"auditor", "manager"}, []any{"inventory:read", "inventory:write"})
	tr = refresh(tr.RefreshToken, "")
	_, at = e.verify(t, tr.AccessToken)
	check("refresh after an assignment", at, []any{"auditor", "manager"}, []any{"inventory:read", "inventory:write"})

	assign("auditor", false)
	assign("manager", false)
	tr = refresh(tr.RefreshToken, "")
	_, at = e.verify(t, tr.AccessToken)
	check("refresh with no roles left", at, []any{}, []any{})
	check("introspection with no roles left", introspected(tr.AccessToken), []any{}, []any{})

	// Without the scope: neither at sign-in nor after a narrowed refresh.
	assign("manager", true)
	tr = refresh(tr.RefreshToken, "openid offline_access")
	_, at = e.verify(t, tr.AccessToken)
	absent("a refresh without the roles scope", at)
	tr = signIn("openid")
	_, at = e.verify(t, tr.AccessToken)
	absent("an access token without the roles scope", at)
	absent("introspection without the roles scope", introspected(tr.AccessToken))

	// A Platform Client's Roles, which the refresh reads in tenant scope.
	tr = signInTo(other, "openid roles offline_access")
	_, at = e.verify(t, tr.AccessToken)
	check("platform client", at, []any{"elsewhere"}, []any{"report:read"})
	// A refresh that cannot read the Roles fails and keeps the token usable.
	rename := func(sql string) {
		t.Helper()
		admin, err := pgx.Connect(context.Background(), e.d.AdminURL)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = admin.Close(context.Background()) }()
		if _, err := admin.Exec(context.Background(), sql); err != nil {
			t.Fatal(err)
		}
	}
	rename(`ALTER TABLE membership_roles RENAME TO membership_roles_away`)
	if failed := tryRefresh(other, tr.RefreshToken, ""); failed.Error != "server_error" {
		t.Errorf("refresh without the roles table = %+v", failed)
	}
	rename(`ALTER TABLE membership_roles_away RENAME TO membership_roles`)
	again := tryRefresh(other, tr.RefreshToken, "")
	if again.status != http.StatusOK {
		t.Fatalf("refresh after the failure = %+v", again)
	}
	_, at = e.verify(t, again.AccessToken)
	check("platform client's refresh", at, []any{"elsewhere"}, []any{"report:read"})
}
