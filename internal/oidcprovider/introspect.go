package oidcprovider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/token"
)

// introspection is an RFC 7662 §2.2 response. An inactive token has only
// active=false: the caller learns nothing else about it.
type introspection struct {
	Active    bool     `json:"active"`
	Scope     string   `json:"scope,omitempty"`
	ClientID  string   `json:"client_id,omitempty"`
	TokenType string   `json:"token_type,omitempty"`
	Expiry    int64    `json:"exp,omitempty"`
	IssuedAt  int64    `json:"iat,omitempty"`
	Subject   string   `json:"sub,omitempty"`
	Audience  []string `json:"aud,omitempty"`
	Issuer    string   `json:"iss,omitempty"`
	ID        string   `json:"jti,omitempty"`
	TenantID  string   `json:"tenant_id,omitempty"`
	SID       string   `json:"sid,omitempty"`
	// With the roles scope only: what the Member holds now for the calling
	// Client, not what the token was issued with.
	Roles       *[]string `json:"roles,omitempty"`
	Permissions *[]string `json:"permissions,omitempty"`
}

// introspect answers POST /oauth/introspect (RFC 7662, docs/03 §8) in place
// of the library's handler, which answers errors in plain text and reads
// tokens and credentials from the query string. Only an authenticated
// Client that opted in may ask. Whatever is not a live access token for
// that Client is {"active":false}; a failure to find out is a 500, never
// an answer.
func (p *Provider) introspect(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		oauthError(w, http.StatusMethodNotAllowed, "invalid_request", "use POST")
		return
	}
	// Refusals before the Client is known come before the per-Client limit:
	// they must not use up the allowance of a Client the caller only names.
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "unreadable form body")
		return
	}
	cr, err := clientCredentials(r)
	if err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	p.perClient("introspect", p.limits.IntrospectClient, tooManyJSON, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.introspectAs(w, r, cr)
	})).ServeHTTP(w, r)
}

// introspectAs authenticates the Client and answers for it.
func (p *Provider) introspectAs(w http.ResponseWriter, r *http.Request, cr clients.Credentials) {
	caller, ok := p.authenticate(w, r, cr)
	if !ok {
		return
	}
	switch {
	case caller.AuthMethod == clients.AuthNone:
		refuseClient(w, r, errors.New("a public Client cannot introspect"))
		return
	case !caller.IntrospectionEnabled:
		oauthError(w, http.StatusForbidden, "unauthorized_client", "introspection is not enabled for this client")
		return
	}
	raw := r.PostForm.Get("token")
	if raw == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}
	resp, err := p.storage.introspectToken(r.Context(), raw, p.issuer, caller)
	if err != nil {
		_ = serverError(r.Context(), "introspect", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// introspectToken reports on an access token for the calling Client. It is
// active while it is one of our unexpired access tokens with the caller in
// its aud, its Client is enabled, and what it stands for still does
// (accessStands).
//
// The state is read from PostgreSQL every time and never cached: several
// revocations run in their caller's transaction, so a cached "active"
// could outlive one, and an answer after a revocation must be inactive.
// The same goes for the Roles and Permissions it reports, and for scopes
// that are Permissions: one the Member lost since is left out.
func (s *Storage) introspectToken(ctx context.Context, raw, issuer string, caller clients.Client) (introspection, error) {
	c, sid, err := s.parseSessionToken(ctx, raw, issuer)
	if errors.Is(err, errTokenRefused) {
		return introspection{}, nil
	}
	if err != nil {
		return introspection{}, err
	}
	// No leeway on exp here: an expired token is not active.
	if !slices.Contains([]string(c.Audience), caller.ClientID) || c.IssuedAt == nil || !time.Now().Before(c.Expiry.Time()) {
		return introspection{}, nil
	}
	accountID, err := identity.ParseSubject(c.Subject)
	if err != nil {
		return introspection{}, nil
	}
	tenantID, ok := token.ParseTenantClaim(c.TenantID)
	if !ok {
		return introspection{}, nil
	}
	issuedTo := caller
	if c.ClientID != caller.ClientID { // a token another Client got for this audience
		issuedTo, err = s.registry.Get(ctx, c.ClientID)
		if errors.Is(err, clients.ErrNotFound) || (err == nil && !issuedTo.Enabled) {
			return introspection{}, nil
		}
		if err != nil {
			return introspection{}, fmt.Errorf("token's client: %w", err)
		}
	}
	live := false
	var now effectiveAccess
	err = s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		live, err = accessStands(ctx, tx, issuedTo, session.AccessGrant{
			SessionID: sid, AccountID: accountID, ClientID: issuedTo.ID, TenantID: tenantID, IssuedAt: c.IssuedAt.Time(),
		})
		if err != nil || !live {
			return err
		}
		now, err = resolveAccess(ctx, tx, tenantID, accountID, caller.ID, strings.Fields(c.Scope))
		return err
	})
	if err != nil || !live {
		return introspection{}, err
	}
	out := introspection{
		Active: true, Scope: strings.Join(now.scopes, " "), ClientID: c.ClientID, TokenType: "Bearer",
		Expiry: c.Expiry.Time().Unix(), IssuedAt: c.IssuedAt.Time().Unix(),
		Subject: c.Subject, Audience: c.Audience, Issuer: c.Issuer, ID: c.ID, TenantID: c.TenantID, SID: c.SID,
	}
	if authority := now.roles(); authority != nil {
		out.Roles, out.Permissions = &authority.Roles, &authority.Permissions
	}
	return out, nil
}

// accessStands reports whether what an access token of client c was issued
// for still stands: its Grant and IAM Session (session.GrantIsLive), its
// Account is active, and may still enter the Tenant with the Client
// (Membership and Tenant active, Client enabled there). Introspection and
// userinfo ask it on every call. tx is account-scoped.
func accessStands(ctx context.Context, tx pgx.Tx, c clients.Client, g session.AccessGrant) (bool, error) {
	live, err := session.GrantIsLive(ctx, tx, g)
	if err != nil || !live {
		return false, err
	}
	// Disabling an Account ends its sessions; its status counts on its own too.
	acc, err := identity.GetAccount(ctx, tx, g.AccountID)
	if err != nil {
		return false, err // the Grant references it, so it exists
	}
	if acc.Status != identity.StatusActive {
		return false, nil
	}
	_, err = findEligible(ctx, tx, g.AccountID, c.ID, g.TenantID, c.OwnerTenantID)
	if errors.Is(err, errNotEligible) {
		return false, nil
	}
	return err == nil, err
}

// clientCredentials reads a form POST's client authentication: the Basic
// header, or client_id, client_secret and client_assertion in the body
// (never the query string). Using two methods at once is an error
// (RFC 6749 §2.3).
func clientCredentials(r *http.Request) (clients.Credentials, error) {
	f := r.PostForm
	cr := clients.Credentials{
		ClientID: f.Get("client_id"), Secret: f.Get("client_secret"), SecretVia: clients.SecretInFormBody,
		Assertion: f.Get("client_assertion"), AssertionType: f.Get("client_assertion_type"),
	}
	user, pass, basic := r.BasicAuth()
	inBody := cr.Secret != ""
	assertion := cr.Assertion != "" || cr.AssertionType != ""
	if (basic && inBody) || (basic && assertion) || (inBody && assertion) {
		return cr, errors.New("more than one client authentication method")
	}
	if !basic {
		return cr, nil
	}
	id, err := url.QueryUnescape(user)
	if err != nil {
		return cr, errors.New("malformed Basic credentials")
	}
	secret, err := url.QueryUnescape(pass)
	if err != nil {
		return cr, errors.New("malformed Basic credentials")
	}
	if cr.ClientID != "" && cr.ClientID != id {
		return cr, errors.New("client_id does not match the Basic credentials")
	}
	cr.ClientID, cr.Secret, cr.SecretVia = id, secret, clients.SecretInBasicHeader
	return cr, nil
}

// refuseClient answers a failed client authentication (RFC 6749 §5.2). The
// reason is only logged.
func refuseClient(w http.ResponseWriter, r *http.Request, err error) {
	slog.DebugContext(r.Context(), "client refused", "path", r.URL.Path, "err", err)
	w.Header().Set("WWW-Authenticate", `Basic realm="iam"`)
	oauthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
}

// oauthError answers with an RFC 6749 §5.2 error body.
func oauthError(w http.ResponseWriter, status int, code, description string) {
	body := map[string]string{"error": code}
	if description != "" {
		body["error_description"] = description
	}
	writeJSON(w, status, body)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
