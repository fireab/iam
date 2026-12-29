package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/oidcprovider"
)

// ListClients lists the Clients the caller's Tenant owns.
func (s *Server) ListClients(ctx context.Context, r apigen.ListClientsRequestObject) (apigen.ListClientsResponseObject, error) {
	limit, after, err := pageOf(r.Params.Limit, r.Params.Cursor)
	if err != nil {
		return nil, err
	}
	var typ clients.Type
	if r.Params.Type != nil {
		typ = clients.Type(*r.Params.Type)
		if !slices.Contains([]clients.Type{clients.TypePublic, clients.TypeConfidential, clients.TypeService}, typ) {
			return nil, badQuery("type", "invalid_value", "Must be public, confidential or service")
		}
	}
	var rows []clients.Client
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		var err error
		rows, err = clients.ListOwn(ctx, tx, by.TenantID, typ, after, int32(limit)+1) // #nosec G115 -- at most maxLimit
		return err
	}); err != nil {
		return nil, err
	}
	rows, next := page(rows, limit, func(c clients.Client) uuid.UUID { return c.ID })
	out := apigen.ListClients200JSONResponse{Data: []apigen.Client{}, NextCursor: next}
	for _, c := range rows {
		a, err := client(c)
		if err != nil {
			return nil, err
		}
		out.Data = append(out.Data, a)
	}
	return out, nil
}

// CreateClient registers a Tenant Client or Service Client. Its secret is in
// this answer only.
func (s *Server) CreateClient(ctx context.Context, r apigen.CreateClientRequestObject) (apigen.CreateClientResponseObject, error) {
	b := r.Body
	service, err := serviceSettings(b.Service)
	if err != nil {
		return nil, err
	}
	in := clients.NewClient{Name: b.Name, Type: clients.Type(b.Type), AuthMethod: clients.AuthMethod(b.AuthMethod), Service: service}
	set(&in.Development, b.Development)
	set(&in.RedirectURIs, b.RedirectUris)
	set(&in.PostLogoutRedirectURIs, b.PostLogoutRedirectUris)
	set(&in.AllowedScopes, b.AllowedScopes)
	set(&in.IntrospectionEnabled, b.IntrospectionEnabled)
	set(&in.BackchannelLogoutURI, given(b.BackchannelLogoutUri))
	keys, err := jwks(b.Keys)
	if err != nil {
		return nil, err
	}
	set(&in.Keys, keys)
	var out apigen.ClientCreated
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		in.OwnerTenantID = &by.TenantID
		c, secret, err := clients.Create(ctx, tx, in, clientActor(by.ID))
		if err != nil {
			return clientError(err)
		}
		if err := noStronger(by, c); err != nil {
			return err
		}
		a, err := client(c)
		if err != nil {
			return err
		}
		out = created(a, secret)
		return nil
	}); err != nil {
		return nil, err
	}
	return apigen.CreateClient201JSONResponse{Body: out, Headers: apigen.CreateClient201ResponseHeaders{
		ETag: &out.Etag, Location: location("clients", out.Id),
	}}, nil
}

// GetClient returns one Client the Tenant owns, with its ETag.
func (s *Server) GetClient(ctx context.Context, r apigen.GetClientRequestObject) (apigen.GetClientResponseObject, error) {
	id, err := pathID("cli_", r.Cli)
	if err != nil {
		return nil, err
	}
	var out apigen.Client
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		c, err := clients.GetOwn(ctx, tx, by.TenantID, id)
		if err != nil {
			return clientError(err)
		}
		out, err = client(c)
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.GetClient200JSONResponse{Body: out, Headers: apigen.GetClient200ResponseHeaders{ETag: &out.Etag}}, nil
}

// inOwn is inTenant with a Client the Tenant owns, locked for a change.
func (s *Server) inOwn(ctx context.Context, cli string, fn func(pgx.Tx, oidcprovider.ServiceCaller, clients.Client) error) error {
	id, err := pathID("cli_", cli)
	if err != nil {
		return err
	}
	return s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		c, err := clients.LockOwn(ctx, tx, by.TenantID, id)
		if err != nil {
			return clientError(err)
		}
		return fn(tx, by, c)
	})
}

// UpdateClient changes a Client the Tenant owns.
func (s *Server) UpdateClient(ctx context.Context, r apigen.UpdateClientRequestObject) (apigen.UpdateClientResponseObject, error) {
	b := r.Body
	ch := clients.Change{
		Name: b.Name, RedirectURIs: b.RedirectUris, PostLogoutRedirectURIs: b.PostLogoutRedirectUris, AllowedScopes: b.AllowedScopes,
		BackchannelLogoutURI: given(b.BackchannelLogoutUri), IntrospectionEnabled: b.IntrospectionEnabled,
		Enabled: b.Enabled,
	}
	var err error
	if ch.Service, err = serviceSettings(b.Service); err != nil {
		return nil, err
	}
	if ch.Keys, err = jwks(b.Keys); err != nil {
		return nil, err
	}
	if ch == (clients.Change{}) {
		return nil, errNothingToChange
	}
	var out apigen.Client
	if err := s.inOwn(ctx, r.Cli, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client) error {
		if err := checkTag(r.Params.IfMatch, etag(c.Version)); err != nil {
			return err
		}
		if ch.Service != nil || ch.Keys != nil {
			if err := noStronger(by, c); err != nil { // before it, so its rights cannot be taken over
				return err
			}
		}
		if ch.Service != nil && !b.Service.OnboardingMethods.IsSpecified() && c.Service != nil {
			ch.Service.OnboardingMethods = c.Service.OnboardingMethods // left out is not null, which means all
		}
		c, err := clients.Update(ctx, tx, c, ch, clientActor(by.ID))
		if err != nil {
			return clientError(err)
		}
		if ch.Service != nil {
			if err := noStronger(by, c); err != nil {
				return err
			}
		}
		out, err = client(c)
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.UpdateClient200JSONResponse{Body: out, Headers: apigen.UpdateClient200ResponseHeaders{ETag: &out.Etag}}, nil
}

// DeleteClient removes a Client the Tenant owns with all it has.
func (s *Server) DeleteClient(ctx context.Context, r apigen.DeleteClientRequestObject) (apigen.DeleteClientResponseObject, error) {
	if err := s.inOwn(ctx, r.Cli, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client) error {
		return clients.Delete(ctx, tx, c, clientActor(by.ID))
	}); err != nil {
		return nil, err
	}
	return apigen.DeleteClient204Response{}, nil
}

// ResetClientSecret gives a Client a new secret, shown in this answer only.
func (s *Server) ResetClientSecret(ctx context.Context, r apigen.ResetClientSecretRequestObject) (apigen.ResetClientSecretResponseObject, error) {
	var out apigen.ResetClientSecret200JSONResponse
	if err := s.inOwn(ctx, r.Cli, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client) error {
		if err := noStronger(by, c); err != nil {
			return err
		}
		var err error
		out.Secret, err = clients.ResetSecret(ctx, tx, c, clientActor(by.ID))
		return clientError(err)
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// noStronger refuses a Service Client that may do what the caller's token
// may not: with its Credentials the caller could act beyond its own scopes.
func noStronger(by oidcprovider.ServiceCaller, c clients.Client) error {
	if c.Service == nil {
		return nil
	}
	refused := &Error{Status: http.StatusForbidden, Code: "insufficient_scope", Title: "The token does not allow this"}
	for _, scope := range c.Service.APIScopes {
		if !slices.Contains(by.Scopes, scope) {
			refused.Detail = "Required scope: " + scope + ", which the Service Client has or would get"
			return refused
		}
	}
	if by.OnboardingMethods == nil || !slices.Contains(c.Service.APIScopes, "users:create") {
		return nil
	}
	if c.Service.OnboardingMethods == nil || slices.ContainsFunc(c.Service.OnboardingMethods, func(m string) bool { return !slices.Contains(by.OnboardingMethods, m) }) {
		refused.Detail = "The Service Client has or would get an Onboarding Method that the caller may not use"
		return refused
	}
	return nil
}

func client(c clients.Client) (apigen.Client, error) {
	out := apigen.Client{
		Id: "cli_" + c.ID.String(), ClientId: c.ClientID, Owner: apigen.ClientOwnerPlatform, Name: c.Name, Type: apigen.ClientType(c.Type),
		AuthMethod: apigen.ClientAuthMethod(c.AuthMethod), Development: c.Development, FirstParty: c.FirstParty, PkceOptional: c.PKCEOptional,
		RedirectUris: c.RedirectURIs, PostLogoutRedirectUris: c.PostLogoutRedirectURIs, AllowedScopes: c.AllowedScopes,
		IntrospectionEnabled: c.IntrospectionEnabled, Enabled: c.Enabled, Keys: []apigen.Jwk{},
		BackchannelLogoutUri: nullable.NewNullNullable[string](),
		CreatedAt:            c.CreatedAt.UTC(), UpdatedAt: c.UpdatedAt.UTC(), Etag: etag(c.Version),
	}
	if c.OwnerTenantID != nil {
		t := "ten_" + c.OwnerTenantID.String()
		out.Owner, out.TenantId = apigen.ClientOwnerTenant, &t
	}
	if c.BackchannelLogoutURI != "" {
		out.BackchannelLogoutUri.Set(c.BackchannelLogoutURI)
	}
	for _, k := range c.Keys.Keys {
		raw, err := json.Marshal(k)
		if err != nil {
			return apigen.Client{}, err
		}
		var j apigen.Jwk
		if err := json.Unmarshal(raw, &j); err != nil {
			return apigen.Client{}, err
		}
		out.Keys = append(out.Keys, j)
	}
	if c.Service != nil {
		sv := apigen.ServiceSettings{ApiScopes: []apigen.TenantScope{}, OnboardingMethods: nullable.NewNullNullable[[]apigen.OnboardingMethod]()}
		for _, sc := range c.Service.APIScopes {
			sv.ApiScopes = append(sv.ApiScopes, apigen.TenantScope(sc))
		}
		if c.Service.OnboardingMethods != nil {
			methods := []apigen.OnboardingMethod{}
			for _, m := range c.Service.OnboardingMethods {
				methods = append(methods, apigen.OnboardingMethod(m))
			}
			sv.OnboardingMethods.Set(methods)
		}
		out.Service = &sv
	}
	return out, nil
}

// created is the only place a Client and a secret meet.
func created(a apigen.Client, secret string) apigen.ClientCreated {
	out := apigen.ClientCreated{
		Id: a.Id, ClientId: a.ClientId, Owner: a.Owner, TenantId: a.TenantId, Name: a.Name, Type: a.Type, AuthMethod: a.AuthMethod,
		Development: a.Development, FirstParty: a.FirstParty, PkceOptional: a.PkceOptional, RedirectUris: a.RedirectUris,
		PostLogoutRedirectUris: a.PostLogoutRedirectUris, AllowedScopes: a.AllowedScopes, BackchannelLogoutUri: a.BackchannelLogoutUri,
		IntrospectionEnabled: a.IntrospectionEnabled, Enabled: a.Enabled, Keys: a.Keys, Service: a.Service,
		CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt, Etag: a.Etag,
	}
	if secret != "" {
		out.Secret = &secret
	}
	return out
}

func serviceSettings(s *apigen.ServiceSettings) (*clients.ServiceSettings, error) {
	if s == nil {
		return nil, nil
	}
	if s.ApiScopes == nil { // left out it would take them all away
		return nil, invalid(fieldError("/service/api_scopes", "required", "Is required"))
	}
	out := &clients.ServiceSettings{APIScopes: []string{}}
	for _, sc := range s.ApiScopes {
		out.APIScopes = append(out.APIScopes, string(sc))
	}
	if methods, err := s.OnboardingMethods.Get(); err == nil { // else absent or null: all of the Policy's
		out.OnboardingMethods = []string{}
		for _, m := range methods {
			out.OnboardingMethods = append(out.OnboardingMethods, string(m))
		}
	}
	return out, nil
}

func jwks(keys *[]apigen.Jwk) (*[]json.RawMessage, error) {
	if keys == nil {
		return nil, nil
	}
	out := []json.RawMessage{}
	for _, k := range *keys {
		raw, err := json.Marshal(k)
		if err != nil {
			return nil, err
		}
		out = append(out, raw)
	}
	return &out, nil
}

// given is a member that null clears: nil when it was left out, empty for
// null.
func given(v nullable.Nullable[string]) *string {
	if !v.IsSpecified() {
		return nil
	}
	s, _ := v.Get() // null: empty
	return &s
}

// clientError words a refusal of internal/clients.
func clientError(err error) error {
	switch {
	case errors.Is(err, clients.ErrNotFound), errors.Is(err, clients.ErrRoleNotFound), errors.Is(err, clients.ErrPermissionNotFound):
		return ErrNotFound
	case errors.Is(err, clients.ErrRoleExists), errors.Is(err, clients.ErrPermissionExists):
		return errExists
	case errors.Is(err, clients.ErrNotRoleOwner):
		return errNotOwner
	case errors.Is(err, clients.ErrNoSecret):
		return &Error{Status: http.StatusConflict, Code: "invalid_state", Title: "The Client uses no secret", Detail: "Its auth_method is not a client_secret one"}
	}
	if bad := clientFaults("", err); bad != nil {
		return invalid(bad...)
	}
	return err
}

var errNotOwner = &Error{Status: http.StatusForbidden, Code: "not_owner", Title: "The Platform defines this, not the Tenant"}

// clientFaults are the invalid settings err lists, with pointers below at;
// nil if err is something else.
func clientFaults(at string, err error) []apigen.FieldError {
	var bad *clients.ValidationError
	if !errors.As(err, &bad) {
		return nil
	}
	var out []apigen.FieldError
	for _, f := range bad.Fields {
		pointer := at
		if f.Path != "" {
			pointer += "/" + f.Path
		}
		out = append(out, fieldError(pointer, "invalid_value", sentence(f.Message)))
	}
	return out
}

// ListEnabledPlatformClients lists the Platform Clients the Tenant can use.
func (s *Server) ListEnabledPlatformClients(ctx context.Context, r apigen.ListEnabledPlatformClientsRequestObject) (apigen.ListEnabledPlatformClientsResponseObject, error) {
	limit, after, err := pageOf(r.Params.Limit, r.Params.Cursor)
	if err != nil {
		return nil, err
	}
	var rows []clients.PlatformClientState
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		var err error
		rows, err = clients.ListPlatformClients(ctx, tx, by.TenantID, after, int32(limit)+1) // #nosec G115 -- at most maxLimit
		return err
	}); err != nil {
		return nil, err
	}
	rows, next := page(rows, limit, func(c clients.PlatformClientState) uuid.UUID { return c.ID })
	out := apigen.ListEnabledPlatformClients200JSONResponse{Data: []apigen.PlatformClient{}, NextCursor: next}
	for _, c := range rows {
		out.Data = append(out.Data, platformClient(c))
	}
	return out, nil
}

// SetPlatformClientEnablement enables or disables a Platform Client for the
// Tenant.
func (s *Server) SetPlatformClientEnablement(ctx context.Context, r apigen.SetPlatformClientEnablementRequestObject) (apigen.SetPlatformClientEnablementResponseObject, error) {
	id, err := pathID("cli_", r.Cli)
	if err != nil {
		return nil, err
	}
	if !hasMember(ctx, "enabled") { // left out it would read as false
		return nil, invalid(fieldError("/enabled", "required", "Is required"))
	}
	var out apigen.PlatformClient
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		c, st, err := clients.LockEnablement(ctx, tx, by.TenantID, id)
		if err != nil {
			return clientError(err)
		}
		if err := checkTag(r.Params.IfMatch, etag(st.Version)); err != nil {
			return err
		}
		if err := clients.SetEnablement(ctx, tx, by.TenantID, c, r.Body.Enabled, clientActor(by.ID)); err != nil {
			return err
		}
		_, st, err = clients.LockEnablement(ctx, tx, by.TenantID, id)
		out = platformClient(st)
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.SetPlatformClientEnablement200JSONResponse{Body: out, Headers: apigen.SetPlatformClientEnablement200ResponseHeaders{ETag: &out.Etag}}, nil
}

func platformClient(c clients.PlatformClientState) apigen.PlatformClient {
	return apigen.PlatformClient{Id: "cli_" + c.ID.String(), ClientId: c.ClientID, Name: c.Name, Type: apigen.ClientType(c.Type), Enabled: c.Enabled, Etag: etag(c.Version)}
}
