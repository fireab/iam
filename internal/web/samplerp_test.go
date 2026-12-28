package web_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/examples/samplerp"
	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
	"github.com/fireab/iam/internal/web"
)

// TestSampleRelyingParty is the M1 exit criterion "a sample web app logs
// in" (docs/12-plan.md): the sample app signs in with a confidential
// Client, verifies the ID token itself, calls userinfo and logs out.
func TestSampleRelyingParty(t *testing.T) {
	e := newEnv(t, fastArgon2)
	ctx := context.Background()

	var handler http.Handler
	rpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(rpSrv.Close)

	clientID := "sample-rp-" + uuid.NewString()[:8]
	var secret string
	err := e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		ten, err := tenancy.GetBySlug(ctx, tx, "login")
		if err != nil {
			return err
		}
		_, secret, err = clients.Create(ctx, tx, clients.NewClient{
			ClientID: clientID, Name: "Sample RP", Type: clients.TypeConfidential, AuthMethod: clients.AuthClientSecretBasic,
			OwnerTenantID: &ten.ID, Development: true, FirstParty: true, AllowedScopes: []string{"openid", "email"},
			RedirectURIs:           []string{rpSrv.URL + samplerp.CallbackPath},
			PostLogoutRedirectURIs: []string{rpSrv.URL + "/"},
		}, audit.Actor{Type: audit.ActorSystem})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	opClient := *e.srv.Client() // trusts the test provider's certificate
	app, err := samplerp.New(ctx, samplerp.Config{
		Issuer: e.srv.URL, ClientID: clientID, ClientSecret: secret, BaseURL: rpSrv.URL,
		Scopes: []string{"openid", "email"}, TenantID: token.TenantClaim(e.tenantID), HTTPClient: &opClient,
	})
	if err != nil {
		t.Fatal(err)
	}
	handler = app.Handler()

	b := e.browser(t)
	follow := func(r response, want int) response {
		t.Helper()
		if r.status != want {
			t.Fatalf("status %d, want %d: %s", r.status, want, r.body)
		}
		return b.do(t, "GET", r.header.Get("Location"), nil, nil)
	}

	// RP → authorize → login page.
	authz := follow(b.do(t, "GET", rpSrv.URL+samplerp.LoginPath, nil, nil), http.StatusFound)
	loc, _ := url.Parse(authz.header.Get("Location"))
	if authz.status != http.StatusFound || loc == nil || loc.Path != web.LoginPath {
		t.Fatalf("authorize = %d %s", authz.status, authz.header.Get("Location"))
	}
	id := loc.Query().Get("authRequest")
	pw := b.toPassword(t, id, userEmail)
	// Password → provider callback → RP callback → RP home.
	cb := follow(b.submitPassword(t, id, pw, userEmail, userPassword), http.StatusSeeOther)
	rpCallback := follow(cb, http.StatusFound)
	home := follow(rpCallback, http.StatusFound)
	if home.status != http.StatusOK || !strings.Contains(home.body, "Signed in.") {
		t.Fatalf("home after login = %d: %s", home.status, home.body)
	}
	for _, want := range []string{token.TenantClaim(e.tenantID), `&#34;email&#34;: &#34;` + userEmail} {
		if !strings.Contains(home.body, want) {
			t.Errorf("home page lacks %s:\n%s", want, home.body)
		}
	}

	// Logout: RP → end_session → back to the RP, signed out everywhere.
	endSession := b.do(t, "POST", rpSrv.URL+samplerp.LogoutPath, url.Values{}, nil)
	if endSession.status != http.StatusSeeOther || !strings.Contains(endSession.header.Get("Location"), oidcprovider.LogoutPath) {
		t.Fatalf("logout = %d %s", endSession.status, endSession.header.Get("Location"))
	}
	back := b.do(t, "GET", endSession.header.Get("Location"), nil, nil)
	if back.status != http.StatusFound || back.header.Get("Location") != rpSrv.URL+"/" {
		t.Fatalf("end_session = %d %s", back.status, back.header.Get("Location"))
	}
	if home := b.do(t, "GET", rpSrv.URL+"/", nil, nil); !strings.Contains(home.body, "Not signed in.") {
		t.Errorf("RP still signed in after logout")
	}
	// The IAM Session ended too: a new login asks for credentials.
	again := follow(b.do(t, "GET", rpSrv.URL+samplerp.LoginPath, nil, nil), http.StatusFound)
	loc, _ = url.Parse(again.header.Get("Location"))
	if page := b.do(t, "GET", again.header.Get("Location"), nil, nil); loc == nil || page.status != http.StatusOK || !strings.Contains(page.body, `name="identifier"`) {
		t.Fatalf("login after logout = %d %s", page.status, again.header.Get("Location"))
	}
}
