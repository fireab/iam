package web_test

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// The token contents matrix (123ru7v3cjj), the M4 exit criterion: a
// Platform, a Tenant and a Third-party Client × two Tenants × the scope sets
// of matrixRows. It compares the whole set of claims, so a claim nobody
// expected fails it too. A new claim or scope belongs in matrixRows, with the
// value docs/03 §6-7 gives it.

// matrixClaims are what one sign-in must give, besides the claims every
// token has (tokenMatrix.check).
type matrixClaims struct {
	scope                     string // the scopes in effect
	access, idToken, userinfo claimSet
}

type claimSet map[string]any

const pictureURL = "https://cdn.example.com/ana.png"

// matrixRow is one scope set and what it gives in each Tenant.
type matrixRow struct {
	scope       string
	login, beta matrixClaims
}

func (r matrixRow) in(tenant string) matrixClaims {
	switch tenant {
	case "login":
		return r.login
	case "beta":
		return r.beta
	}
	panic("no such Tenant in the matrix: " + tenant)
}

const everyScope = "openid profile email roles tenant:attributes inventory:read inventory:write offline_access"

// matrixRows is the expected contents for a Client whose Roles are named
// after kind. The Member is a viewer in Login and a manager in Beta.
func matrixRows(kind string) []matrixRow {
	viewer, manager := []any{kind + "-viewer"}, []any{kind + "-manager"}
	viewerMay, managerMay := []any{"inventory:read", kind + ":view"}, []any{"inventory:read", "inventory:write", kind + ":manage"}
	return []matrixRow{
		{
			scope: "openid",
			login: matrixClaims{scope: "openid"},
			beta:  matrixClaims{scope: "openid"},
		},
		{ // no roles scope: no roles, not even where they are mapped
			scope: "openid email tenant:attributes",
			login: matrixClaims{
				scope:    "openid email tenant:attributes",
				access:   claimSet{"staff_no": "A-107"},
				idToken:  claimSet{"staff_no": "A-107"},
				userinfo: claimSet{"staff_no": "A-107", "email": userEmail, "email_verified": true},
			},
			beta: matrixClaims{
				scope:    "openid email tenant:attributes",
				access:   claimSet{"staff_no": "B-204", "region": "beta-south"},
				idToken:  claimSet{"staff_no": "B-204"},
				userinfo: claimSet{"staff_no": "B-204", "region": "beta-south", "email": userEmail, "email_verified": true},
			},
		},
		{ // no attributes scope: no attributes
			scope: "openid roles",
			login: matrixClaims{
				scope:    "openid roles",
				access:   claimSet{"roles": viewer, "permissions": viewerMay},
				idToken:  claimSet{"teams": viewer},
				userinfo: claimSet{"teams": viewer},
			},
			beta: matrixClaims{
				scope:    "openid roles",
				access:   claimSet{"roles": manager, "permissions": managerMay},
				idToken:  claimSet{"teams": manager},
				userinfo: claimSet{"teams": manager},
			},
		},
		{ // a Permission not held: its scope and what it gates are dropped
			scope: "openid inventory:read inventory:write",
			login: matrixClaims{scope: "openid inventory:read"},
			beta: matrixClaims{
				scope:  "openid inventory:read inventory:write",
				access: claimSet{"hectares": 22.0},
			},
		},
		{
			scope: everyScope,
			login: matrixClaims{
				scope:    "openid profile email roles tenant:attributes inventory:read offline_access",
				access:   claimSet{"roles": viewer, "permissions": viewerMay, "staff_no": "A-107"},
				idToken:  claimSet{"teams": viewer, "staff_no": "A-107"},
				userinfo: claimSet{"teams": viewer, "staff_no": "A-107", "name": "Ana Bekele", "given_name": "Ana", "family_name": "Bekele", "picture": pictureURL, "locale": "en", "email": userEmail, "email_verified": true},
			},
			beta: matrixClaims{
				scope:    everyScope,
				access:   claimSet{"roles": manager, "permissions": managerMay, "staff_no": "B-204", "region": "beta-south", "hectares": 22.0},
				idToken:  claimSet{"teams": manager, "staff_no": "B-204"},
				userinfo: claimSet{"teams": manager, "staff_no": "B-204", "region": "beta-south", "name": "Ana Bekele", "given_name": "Ana", "family_name": "Bekele", "picture": pictureURL, "locale": "en", "email": userEmail, "email_verified": true},
			},
		},
	}
}

// matrixTenant is one side of the matrix: the Tenant, the Member's browser
// there (its own IAM Session) and what only this Tenant's tokens may say.
type matrixTenant struct {
	tenancy.Tenant
	b          *browser
	membership uuid.UUID
	acr        string
	amr        []any
	only       []string // values that name the Tenant
}

// matrixClient is one kind of Client, by Tenant slug: a Tenant Client works
// in its owner only, so that kind is one Client in each.
type matrixClient struct {
	kind     string
	byTenant map[string]clients.Client
	roles    map[string]uuid.UUID // by Client ID + "/" + role
}

type tokenMatrix struct {
	stepUpEnv
	tenants map[string]*matrixTenant
	kinds   []matrixClient
}

// newTokenMatrix gives one Account a Membership in Login and Beta, with
// other Roles and Tenant Attributes in each. Beta requires MFA, so acr and
// amr differ too.
func newTokenMatrix(t *testing.T) tokenMatrix {
	t.Helper()
	se := newStepUpEnv(t)
	se.env.exec(t, `UPDATE accounts SET display_name = 'Ana Bekele', given_name = 'Ana', family_name = 'Bekele', picture_url = $2, locale = 'en' WHERE id = $1`, se.acct.ID, pictureURL)
	m := tokenMatrix{stepUpEnv: se, tenants: map[string]*matrixTenant{
		"login": {Tenant: se.login, b: se.browser(t), acr: token.ACRPassword, amr: []any{"pwd"}, only: []string{se.login.ID.String(), "A-107", "login-north", "-viewer"}},
		"beta":  {Tenant: se.beta, b: se.browser(t), acr: token.ACRMFA, amr: []any{"pwd", "otp"}, only: []string{se.beta.ID.String(), "B-204", "beta-south", "-manager"}},
	}}
	for slug, attributes := range map[string]tenancy.Attributes{
		"login": {"employee_id": "A-107", "region": "login-north", "hectares": 11},
		"beta":  {"employee_id": "B-204", "region": "beta-south", "hectares": 22},
	} {
		ten := m.tenants[slug]
		m.inTenantOf(t, ten, func(ctx context.Context, tx pgx.Tx) error {
			member, err := tenancy.GetMembership(ctx, tx, ten.ID, se.acct.ID)
			if err != nil {
				return err
			}
			ten.membership = member.ID
			for key, typ := range map[string]tenancy.AttributeType{
				"employee_id": tenancy.AttributeString, "region": tenancy.AttributeString, "hectares": tenancy.AttributeNumber,
			} {
				if _, err := tenancy.DefineAttribute(ctx, tx, ten.ID, tenancy.AttributeDef{Key: key, Type: typ}, system); err != nil {
					return err
				}
			}
			_, err = tenancy.UpdateAttributes(ctx, tx, ten.ID, ten.membership, attributes, system)
			return err
		})
	}
	m.kinds = []matrixClient{m.newKind(t, "platform", false, true), m.newKind(t, "tenant", true, true), m.newKind(t, "thirdparty", false, false)}
	m.enrollTOTP(t, m.tenants["beta"].b)
	return m
}

func (m tokenMatrix) inTenantOf(t *testing.T, ten *matrixTenant, fn func(context.Context, pgx.Tx) error) {
	t.Helper()
	m.inTenantID(t, ten.ID, fn)
}

// kind returns the matrix's Client of that kind.
func (m tokenMatrix) kind(t *testing.T, name string) matrixClient {
	t.Helper()
	for _, k := range m.kinds {
		if k.kind == name {
			return k
		}
	}
	t.Fatalf("no %s Client in the matrix", name)
	return matrixClient{}
}

// newKind registers the Client (one in each Tenant if owned), its Roles and
// its Claim Mapping, and makes the Member viewer in Login and manager in
// Beta. Only Beta maps region.
func (m tokenMatrix) newKind(t *testing.T, kind string, owned, firstParty bool) matrixClient {
	t.Helper()
	ctx := context.Background()
	k := matrixClient{kind: kind, byTenant: map[string]clients.Client{}, roles: map[string]uuid.UUID{}}
	mappings := []clients.ClaimMapping{
		{Claim: "staff_no", Source: clients.SourceAttribute, SourceKey: "employee_id", RequiredScope: "tenant:attributes", InIDToken: true, InAccessToken: true, InUserinfo: true},
		{Claim: "teams", Source: clients.SourceRoles, RequiredScope: "roles", InIDToken: true, InUserinfo: true},
		{Claim: "hectares", Source: clients.SourceAttribute, SourceKey: "hectares", RequiredScope: "inventory:write", InAccessToken: true},
	}
	create := func(owner *uuid.UUID) clients.Client {
		t.Helper()
		var c clients.Client
		if err := m.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
			var err error
			if c, _, err = clients.Create(ctx, tx, clients.NewClient{
				ClientID: kind + "-" + uuid.NewString()[:8], Name: kind, Type: clients.TypePublic, AuthMethod: clients.AuthNone,
				OwnerTenantID: owner, Development: true, FirstParty: firstParty,
				RedirectURIs: []string{redirectURI}, AllowedScopes: strings.Fields(everyScope),
			}, system); err != nil {
				return err
			}
			for _, p := range []string{"inventory:read", "inventory:write", kind + ":view", kind + ":manage"} {
				if _, err := clients.DeclarePermission(ctx, tx, c, p, "", system); err != nil {
					return err
				}
			}
			for name, permissions := range map[string][]string{
				"viewer":  {"inventory:read", kind + ":view"},
				"manager": {"inventory:read", "inventory:write", kind + ":manage"},
				"auditor": {"inventory:write"}, // for TestTokenMatrixAfterChanges
			} {
				r, err := clients.DefineRole(ctx, tx, c, clients.NewRole{Name: kind + "-" + name, Permissions: permissions}, system)
				if err != nil {
					return err
				}
				k.roles[c.ClientID+"/"+name] = r.ID
			}
			if owner != nil {
				return nil // mapped by the owner, below
			}
			for _, cm := range mappings {
				if err := clients.SetClaimMapping(ctx, tx, c, nil, cm, system); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return c
	}
	var shared clients.Client
	if !owned {
		shared = create(nil)
	}
	for slug, ten := range m.tenants {
		c, own := shared, []clients.ClaimMapping(nil)
		if owned {
			c, own = create(&ten.ID), mappings
		}
		if slug == "beta" {
			own = append(own[:len(own):len(own)], clients.ClaimMapping{
				Claim: "region", Source: clients.SourceAttribute, SourceKey: "region", RequiredScope: "tenant:attributes", InAccessToken: true, InUserinfo: true})
		}
		k.byTenant[slug] = c
		m.inTenantOf(t, ten, func(ctx context.Context, tx pgx.Tx) error {
			if !owned {
				if err := clients.SetEnablement(ctx, tx, ten.ID, c, true, system); err != nil {
					return err
				}
			}
			for _, cm := range own {
				if err := clients.SetClaimMapping(ctx, tx, c, &ten.ID, cm, system); err != nil {
					return err
				}
			}
			return nil
		})
	}
	m.setRole(t, k, "login", "viewer", true)
	m.setRole(t, k, "beta", "manager", true)
	return k
}

func (m tokenMatrix) setRole(t *testing.T, k matrixClient, tenant, role string, on bool) {
	t.Helper()
	change := clients.UnassignRole
	if on {
		change = clients.AssignRole
	}
	ten := m.tenants[tenant]
	m.inTenantOf(t, ten, func(ctx context.Context, tx pgx.Tx) error {
		return change(ctx, tx, ten.ID, ten.membership, k.roles[k.byTenant[tenant].ClientID+"/"+role], system)
	})
}

// enrollTOTP signs the browser in to Beta with the second factor it needs.
func (m tokenMatrix) enrollTOTP(t *testing.T, b *browser) {
	t.Helper()
	id, _ := m.enter(t, b, "beta", nil)
	page := b.do(t, "GET", stepUpURL(id), nil, nil)
	r := b.post(t, "/login/stepup/enroll", id, csrfOf(t, page.body), url.Values{
		"enrollment": {match(t, enrollmentRe, page.body)}, "code": {totpAt(t, match(t, secretRe, page.body), 0)}})
	if next := b.do(t, "GET", stepUpURL(id), nil, nil); r.status != http.StatusOK || !isCallback(next.header.Get("Location")) {
		t.Fatalf("enrollment = %d, then %d %s", r.status, next.status, next.header.Get("Location"))
	}
}

// issued is a token response with the code it was exchanged for, "" after a
// refresh.
type issued struct {
	tokenResponse
	code string
}

// enterWith enters the Tenant with the kind's Client. Only the Third-party
// Client may be sent to Consent, which is given.
func (m tokenMatrix) enterWith(t *testing.T, k matrixClient, tenant, scope string) issued {
	t.Helper()
	c := k.byTenant[tenant]
	b := m.tenants[tenant].b.as(c.ClientID)
	id, loc := b.enterAt(t, url.Values{"tenant": {tenant}, "scope": {scope}})
	if !c.FirstParty && strings.Contains(loc, "/login/consent?") {
		loc = b.answer(t, id, b.do(t, "GET", loc, nil, nil), "allow").header.Get("Location")
	}
	code := b.codeAt(t, loc)
	tr := b.exchange(t, code)
	if tr.status != http.StatusOK {
		t.Fatalf("sign in: %+v", tr)
	}
	return issued{tr, code}
}

func (m tokenMatrix) refresh(t *testing.T, k matrixClient, tenant string, tr issued) issued {
	t.Helper()
	next := m.tenants[tenant].b.as(k.byTenant[tenant].ClientID).refresh(t, tr.RefreshToken)
	if next.status != http.StatusOK {
		t.Fatalf("refresh in %s: %+v", tenant, next)
	}
	return issued{tokenResponse: next}
}

// check compares every claim of the access token, the ID token and
// userinfo with want, and the scope of the token response.
func (m tokenMatrix) check(t *testing.T, k matrixClient, tenant string, tr issued, want matrixClaims) {
	t.Helper()
	ten, clientID := m.tenants[tenant], k.byTenant[tenant].ClientID
	typ, access := m.verify(t, tr.AccessToken)
	if typ != token.TypeAccessToken {
		t.Errorf("access token typ = %q", typ)
	}
	_, idToken := m.verify(t, tr.IDToken)
	status, userinfo, _ := ten.b.userinfo(t, http.MethodGet, tr.AccessToken)
	if status != http.StatusOK {
		t.Fatalf("userinfo = %d %v", status, userinfo)
	}

	if tr.Scope != want.scope {
		t.Errorf("token response: scope = %q, want %q", tr.Scope, want.scope)
	}

	sub, sid := identity.Subject(m.acct.ID), access["sid"]
	if s, _ := sid.(string); s == "" {
		t.Error("access token has no sid")
	}
	common := claimSet{"sub": sub, "tenant_id": token.TenantClaim(ten.ID)}
	session := claimSet{"iss": m.srv.URL, "aud": []any{clientID}, "sid": sid, "acr": ten.acr, "amr": ten.amr}
	idOnly := claimSet{"tenant": tenant, "azp": clientID, "at_hash": token.AccessTokenHash(tr.AccessToken)}
	if tr.code != "" {
		idOnly["nonce"] = "n-1"
		idOnly["c_hash"] = token.AccessTokenHash(tr.code) // the same hash, of the code
	}
	compare := func(what string, got map[string]any, changing []string, parts ...claimSet) {
		t.Helper()
		// Times and IDs the test cannot know: present, not compared.
		for _, name := range changing {
			if got[name] == nil {
				t.Errorf("%s: no %s", what, name)
			}
			delete(got, name)
		}
		all := map[string]any{}
		for _, p := range parts {
			maps.Copy(all, p)
		}
		for name := range all {
			wantClaim(t, what, got, name, all[name])
		}
		for name, v := range got {
			if _, ok := all[name]; !ok {
				t.Errorf("%s: unexpected %s = %v", what, name, v)
			}
		}
		// Whatever the table says: nothing of the other Tenant, anywhere.
		raw, _ := json.Marshal(got)
		for slug, other := range m.tenants {
			for _, v := range other.only {
				if slug != tenant && strings.Contains(string(raw), v) {
					t.Errorf("%s in %s has %q of %s: %s", what, tenant, v, slug, raw)
				}
			}
		}
	}
	compare("access token", access, []string{"exp", "iat", "nbf", "jti", "auth_time"},
		common, session, claimSet{"client_id": clientID, "scope": want.scope}, want.access)
	compare("ID token", idToken, []string{"exp", "iat", "auth_time"}, common, session, idOnly, want.idToken)
	var changing []string
	if strings.Contains(" "+want.scope+" ", " profile ") {
		changing = []string{"updated_at"}
	}
	compare("userinfo", userinfo, changing, common, want.userinfo)
}

// TestTokenMatrix: each Client kind, Tenant and scope set gives exactly the
// claims of matrixRows.
func TestTokenMatrix(t *testing.T) {
	m := newTokenMatrix(t)
	for _, k := range m.kinds {
		for tenant := range m.tenants {
			for _, row := range matrixRows(k.kind) {
				t.Run(k.kind+"/"+tenant+"/"+strings.ReplaceAll(row.scope, " ", "+"), func(t *testing.T) {
					m.check(t, k, tenant, m.enterWith(t, k, tenant, row.scope), row.in(tenant))
				})
			}
		}
	}

	// The same in one IAM Session that goes from Tenant to Tenant: Beta's
	// browser enters Login, with the second factor it has, and Beta again.
	login, beta := *m.tenants["login"], m.tenants["beta"]
	login.b, login.acr, login.amr = beta.b, beta.acr, beta.amr
	switching := m
	switching.tenants = map[string]*matrixTenant{"login": &login, "beta": beta}
	for _, k := range m.kinds {
		t.Run("switch/"+k.kind, func(t *testing.T) {
			rows := matrixRows(k.kind)
			row := rows[len(rows)-1]
			for _, tenant := range []string{"beta", "login", "beta"} {
				switching.check(t, k, tenant, switching.enterWith(t, k, tenant, row.scope), row.in(tenant))
			}
		})
	}

	// A Tenant Client has no tokens in the other Tenant.
	for tenant, other := range map[string]string{"login": "beta", "beta": "login"} {
		b := m.tenants[tenant].b.as(m.kind(t, "tenant").byTenant[tenant].ClientID)
		_, loc := b.enterAt(t, url.Values{"tenant": {other}})
		wantClientError(t, tenant+"'s Tenant Client in "+other, loc, "access_denied")
	}
}

// TestTokenMatrixAfterChanges: Roles and Tenant Attributes changed in Login
// show at the next refresh there, and nothing changes in Beta.
func TestTokenMatrixAfterChanges(t *testing.T) {
	m := newTokenMatrix(t)
	setStaffNo := func(t *testing.T, v string) {
		t.Helper()
		ten := m.tenants["login"]
		m.inTenantOf(t, ten, func(ctx context.Context, tx pgx.Tx) error {
			_, err := tenancy.UpdateAttributes(ctx, tx, ten.ID, ten.membership, tenancy.Attributes{"employee_id": v}, system)
			return err
		})
	}
	for _, k := range m.kinds {
		t.Run(k.kind, func(t *testing.T) {
			setStaffNo(t, "A-107")
			rows := matrixRows(k.kind)
			row := rows[len(rows)-1]
			login, beta := m.enterWith(t, k, "login", row.scope), m.enterWith(t, k, "beta", row.scope)

			// Another Role, which holds the Permission that was missing.
			m.setRole(t, k, "login", "viewer", false)
			m.setRole(t, k, "login", "auditor", true)
			setStaffNo(t, "A-108")
			login, beta = m.refresh(t, k, "login", login), m.refresh(t, k, "beta", beta)
			auditor := []any{k.kind + "-auditor"}
			profile := claimSet{"name": "Ana Bekele", "given_name": "Ana", "family_name": "Bekele", "picture": pictureURL, "locale": "en", "email": userEmail, "email_verified": true}
			with := func(more claimSet) claimSet { out := maps.Clone(profile); maps.Copy(out, more); return out }
			m.check(t, k, "login", login, matrixClaims{
				scope:    "openid profile email roles tenant:attributes inventory:write offline_access",
				access:   claimSet{"roles": auditor, "permissions": []any{"inventory:write"}, "staff_no": "A-108", "hectares": 11.0},
				idToken:  claimSet{"teams": auditor, "staff_no": "A-108"},
				userinfo: with(claimSet{"teams": auditor, "staff_no": "A-108"}),
			})
			m.check(t, k, "beta", beta, row.beta)

			// No Role left: empty lists, and no custom scope.
			m.setRole(t, k, "login", "auditor", false)
			login, beta = m.refresh(t, k, "login", login), m.refresh(t, k, "beta", beta)
			m.check(t, k, "login", login, matrixClaims{
				scope:    "openid profile email roles tenant:attributes offline_access",
				access:   claimSet{"roles": []any{}, "permissions": []any{}, "staff_no": "A-108"},
				idToken:  claimSet{"teams": []any{}, "staff_no": "A-108"},
				userinfo: with(claimSet{"teams": []any{}, "staff_no": "A-108"}),
			})
			m.check(t, k, "beta", beta, row.beta)
		})
	}
}
