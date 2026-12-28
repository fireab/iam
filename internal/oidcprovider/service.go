package oidcprovider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/token"
)

// serviceTokens answers grant_type=client_credentials (docs/04 F6) and
// passes every other grant on. The library's own handler cannot be used: it
// reads no client assertion for this grant.
func (p *Provider) serviceTokens(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
			if r.ParseForm() == nil && r.PostForm.Get("grant_type") == string(oidc.GrantTypeClientCredentials) {
				p.serviceToken(w, withRequestActor(r))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (p *Provider) serviceToken(w http.ResponseWriter, r *http.Request) {
	// RFC 6749 §5.1: token responses must not be cached.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	c, ok := p.authenticateClient(w, r)
	if !ok {
		return
	}
	resp, err := p.storage.issueServiceToken(r.Context(), p.issuer, c, r.PostForm.Get("scope"))
	var refusal *oidc.Error
	switch {
	case errors.As(err, &refusal):
		oauthError(w, http.StatusBadRequest, string(refusal.ErrorType), refusal.Description)
	case err != nil:
		_ = serverError(r.Context(), "client credentials", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "")
	default:
		writeJSON(w, http.StatusOK, resp)
	}
}

// serviceTokenResponse has no refresh token (RFC 6749 §4.4.3).
type serviceTokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	Scope       string `json:"scope"`
}

// issueServiceToken signs an access token for an authenticated Service
// Client: always for its own Tenant, with the scopes it asks for, all of
// which its settings must allow. The aud is the issuer, because the token is
// for the Management API; an *oidc.Error is a refusal.
func (s *Storage) issueServiceToken(ctx context.Context, issuer string, c clients.Client, scope string) (serviceTokenResponse, error) {
	if c.Type != clients.TypeService || c.OwnerTenantID == nil || c.Service == nil {
		return serviceTokenResponse{}, oidc.ErrUnauthorizedClient().WithDescription("client_credentials is for Service Clients only")
	}
	var scopes []string
	for _, sc := range strings.Fields(scope) {
		if !slices.Contains(c.Service.APIScopes, sc) {
			return serviceTokenResponse{}, oidc.ErrInvalidScope().WithDescription("a requested scope is not allowed for this client")
		}
		if !slices.Contains(scopes, sc) {
			scopes = append(scopes, sc)
		}
	}
	if len(scopes) == 0 {
		return serviceTokenResponse{}, oidc.ErrInvalidScope().WithDescription("scope is required")
	}
	tenantID := *c.OwnerTenantID
	pol, err := s.policies.Effective(ctx, tenantID, c.ID)
	if errors.Is(err, policy.ErrNotFound) { // the Tenant is gone
		return serviceTokenResponse{}, errServiceTenant()
	}
	if err != nil {
		return serviceTokenResponse{}, fmt.Errorf("effective policy: %w", err)
	}
	claims, err := token.AccessTokenClaims(token.SessionClaims{TenantID: tenantID}, scopes, nil, nil)
	if err != nil {
		return serviceTokenResponse{}, err
	}
	ttl, now := pol.Tokens.AccessTokenTTL.D(), time.Now()
	jti := newTokenID()
	claims["iss"], claims["aud"], claims["jti"] = issuer, []string{issuer}, jti
	claims["sub"], claims["client_id"] = c.ClientID, c.ClientID
	claims["iat"], claims["nbf"], claims["exp"] = now.Unix(), now.Unix(), now.Add(ttl).Unix()
	payload, err := json.Marshal(claims)
	if err != nil {
		return serviceTokenResponse{}, err
	}
	signed, err := token.SignWithType(ctx, s.signer, token.TypeAccessToken, payload)
	if err != nil {
		return serviceTokenResponse{}, err
	}
	by := requestActor(ctx)
	by.Type, by.ID = audit.ActorServiceClient, &c.ID
	err = s.pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if ok, err := tenantActive(ctx, tx, tenantID); err != nil {
			return err
		} else if !ok {
			return errServiceTenant()
		}
		_, err := audit.AppendBy(ctx, tx, by, audit.Event{
			TenantID: &tenantID, Action: "token.issued", TargetType: "client", TargetID: &c.ID, Result: audit.Success,
			Details: map[string]any{"client_id": c.ClientID, "grant_type": string(oidc.GrantTypeClientCredentials), "scopes": scopes, "jti": jti},
		})
		return err
	})
	if err != nil {
		return serviceTokenResponse{}, err
	}
	return serviceTokenResponse{AccessToken: signed, TokenType: "Bearer", ExpiresIn: int64(ttl.Seconds()), Scope: strings.Join(scopes, " ")}, nil
}

// errServiceTenant refuses a Service Client whose Tenant is suspended or
// gone (docs/04 F15).
func errServiceTenant() error {
	return oidc.ErrUnauthorizedClient().WithDescription("the client's tenant is not active")
}

func tenantActive(ctx context.Context, tx pgx.Tx, id uuid.UUID) (bool, error) {
	t, err := dbgen.New(tx).GetTenant(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return t.Status == dbgen.TenantStatusActive, err
}

// ServiceCaller is the Service Client behind a Management API request.
type ServiceCaller struct {
	ID       uuid.UUID // the Client's row ID
	ClientID string
	TenantID uuid.UUID
	Scopes   []string
}

// ErrTokenRefused: the bearer token is not one the Management API takes.
var ErrTokenRefused = errTokenRefused

// ServiceCaller verifies a Management API bearer token (docs/07 §1): one of
// our current access tokens for the IAM itself, issued to a Service Client
// that is still enabled, for the active Tenant that owns it. An Account's
// token (it has a sid) is refused whatever its scopes say. The Client and
// Tenant are read on every call, so disabling or suspending one, or taking a
// scope away, counts at once. Any other error is a failure to check.
func (p *Provider) ServiceCaller(ctx context.Context, raw string) (ServiceCaller, error) {
	s := p.storage
	t, err := s.parseAccessToken(ctx, raw, p.issuer)
	if err != nil {
		return ServiceCaller{}, err
	}
	if t.SID != "" || t.Subject != t.ClientID || !slices.Equal([]string(t.Audience), []string{p.issuer}) {
		return ServiceCaller{}, refused(errors.New("not a Service Client's token for the Management API"))
	}
	tenantID, ok := token.ParseTenantClaim(t.TenantID)
	if !ok {
		return ServiceCaller{}, refused(errors.New("malformed tenant_id"))
	}
	c, err := s.registry.Get(ctx, t.ClientID)
	if errors.Is(err, clients.ErrNotFound) {
		return ServiceCaller{}, refused(err)
	}
	if err != nil {
		return ServiceCaller{}, err
	}
	if !c.Enabled || c.Type != clients.TypeService || c.Service == nil || c.OwnerTenantID == nil || *c.OwnerTenantID != tenantID {
		return ServiceCaller{}, refused(errors.New("client disabled, or not a Service Client of the tenant"))
	}
	active := false
	if err := s.pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		active, err = tenantActive(ctx, tx, tenantID)
		return err
	}); err != nil {
		return ServiceCaller{}, err
	}
	if !active {
		return ServiceCaller{}, refused(errors.New("tenant not active"))
	}
	scopes := slices.DeleteFunc(strings.Fields(t.Scope), func(sc string) bool { return !slices.Contains(c.Service.APIScopes, sc) })
	return ServiceCaller{ID: c.ID, ClientID: c.ClientID, TenantID: tenantID, Scopes: scopes}, nil
}
