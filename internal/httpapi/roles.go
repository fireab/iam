package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/oidcprovider"
)

// inDefined is inTenant with a Client whose Roles and Permissions the Tenant
// defines, locked for a change. A Platform Client's are the Platform's.
func (s *Server) inDefined(ctx context.Context, cli string, fn func(pgx.Tx, oidcprovider.ServiceCaller, clients.Client) error) error {
	return s.inUsable(ctx, cli, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client) error {
		if c.IsPlatform() {
			return errNotOwner
		}
		c, err := clients.LockOwn(ctx, tx, by.TenantID, c.ID)
		if err != nil {
			return clientError(err)
		}
		return fn(tx, by, c)
	})
}

// inRole is inDefined with one of the Client's Roles.
func (s *Server) inRole(ctx context.Context, cli, rol string, fn func(pgx.Tx, oidcprovider.ServiceCaller, clients.Client, clients.Role) error) error {
	id, err := pathID("rol_", rol)
	if err != nil {
		return err
	}
	return s.inDefined(ctx, cli, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client) error {
		r, err := clients.GetRole(ctx, tx, by.TenantID, c, id)
		if err != nil {
			return clientError(err)
		}
		return fn(tx, by, c, r)
	})
}

// inPermission is inDefined with one of the Client's Permissions.
func (s *Server) inPermission(ctx context.Context, cli, prm string, fn func(pgx.Tx, oidcprovider.ServiceCaller, clients.Client, clients.Permission) error) error {
	id, err := pathID("prm_", prm)
	if err != nil {
		return err
	}
	return s.inDefined(ctx, cli, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client) error {
		p, err := clients.GetPermission(ctx, tx, by.TenantID, c, id)
		if err != nil {
			return clientError(err)
		}
		return fn(tx, by, c, p)
	})
}

// ListRoles lists a Client's Roles.
func (s *Server) ListRoles(ctx context.Context, r apigen.ListRolesRequestObject) (apigen.ListRolesResponseObject, error) {
	limit, after, err := pageOf(r.Params.Limit, r.Params.Cursor)
	if err != nil {
		return nil, err
	}
	var rows []clients.Role
	if err := s.inUsable(ctx, r.Cli, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client) error {
		var err error
		rows, err = clients.ListRoles(ctx, tx, by.TenantID, c, after, int32(limit)+1) // #nosec G115 -- at most maxLimit
		return err
	}); err != nil {
		return nil, err
	}
	rows, next := page(rows, limit, func(r clients.Role) uuid.UUID { return r.ID })
	out := apigen.ListRoles200JSONResponse{Data: []apigen.Role{}, NextCursor: next}
	for _, r := range rows {
		out.Data = append(out.Data, role(r))
	}
	return out, nil
}

// CreateRole defines a Role of a Tenant Client.
func (s *Server) CreateRole(ctx context.Context, r apigen.CreateRoleRequestObject) (apigen.CreateRoleResponseObject, error) {
	in := clients.NewRole{Name: r.Body.Name}
	set(&in.Description, r.Body.Description)
	set(&in.Permissions, r.Body.Permissions)
	var out apigen.Role
	if err := s.inDefined(ctx, r.Cli, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client) error {
		made, err := clients.DefineRole(ctx, tx, c, in, clientActor(by.ID))
		out = role(made)
		return clientError(err)
	}); err != nil {
		return nil, err
	}
	return apigen.CreateRole201JSONResponse{Body: out, Headers: apigen.CreateRole201ResponseHeaders{
		ETag: &out.Etag, Location: location("clients/"+r.Cli+"/roles", out.Id),
	}}, nil
}

// GetRole returns one Role with its ETag.
func (s *Server) GetRole(ctx context.Context, r apigen.GetRoleRequestObject) (apigen.GetRoleResponseObject, error) {
	id, err := pathID("rol_", r.Rol)
	if err != nil {
		return nil, err
	}
	var out apigen.Role
	if err := s.inUsable(ctx, r.Cli, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client) error {
		found, err := clients.GetRole(ctx, tx, by.TenantID, c, id)
		out = role(found)
		return clientError(err)
	}); err != nil {
		return nil, err
	}
	return apigen.GetRole200JSONResponse{Body: out, Headers: apigen.GetRole200ResponseHeaders{ETag: &out.Etag}}, nil
}

// UpdateRole changes a Role's description, Permissions or both.
func (s *Server) UpdateRole(ctx context.Context, r apigen.UpdateRoleRequestObject) (apigen.UpdateRoleResponseObject, error) {
	ch := clients.RoleChange{Description: given(r.Body.Description), Permissions: r.Body.Permissions}
	if ch == (clients.RoleChange{}) {
		return nil, errNothingToChange
	}
	var out apigen.Role
	if err := s.inRole(ctx, r.Cli, r.Rol, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client, have clients.Role) error {
		if err := checkTag(r.Params.IfMatch, etag(have.Version)); err != nil {
			return err
		}
		if err := clients.UpdateRole(ctx, tx, c, have, ch, clientActor(by.ID)); err != nil {
			return clientError(err)
		}
		now, err := clients.GetRole(ctx, tx, by.TenantID, c, have.ID)
		out = role(now)
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.UpdateRole200JSONResponse{Body: out, Headers: apigen.UpdateRole200ResponseHeaders{ETag: &out.Etag}}, nil
}

// DeleteRole removes a Role and takes it from every Member.
func (s *Server) DeleteRole(ctx context.Context, r apigen.DeleteRoleRequestObject) (apigen.DeleteRoleResponseObject, error) {
	if err := s.inRole(ctx, r.Cli, r.Rol, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client, have clients.Role) error {
		return clients.DeleteRole(ctx, tx, c, have, clientActor(by.ID))
	}); err != nil {
		return nil, err
	}
	return apigen.DeleteRole204Response{}, nil
}

// ListPermissions lists a Client's Permissions.
func (s *Server) ListPermissions(ctx context.Context, r apigen.ListPermissionsRequestObject) (apigen.ListPermissionsResponseObject, error) {
	limit, after, err := pageOf(r.Params.Limit, r.Params.Cursor)
	if err != nil {
		return nil, err
	}
	var rows []clients.Permission
	if err := s.inUsable(ctx, r.Cli, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client) error {
		var err error
		rows, err = clients.ListPermissions(ctx, tx, by.TenantID, c, after, int32(limit)+1) // #nosec G115 -- at most maxLimit
		return err
	}); err != nil {
		return nil, err
	}
	rows, next := page(rows, limit, func(p clients.Permission) uuid.UUID { return p.ID })
	out := apigen.ListPermissions200JSONResponse{Data: []apigen.Permission{}, NextCursor: next}
	for _, p := range rows {
		out.Data = append(out.Data, permission(p))
	}
	return out, nil
}

// CreatePermission declares a Permission of a Tenant Client.
func (s *Server) CreatePermission(ctx context.Context, r apigen.CreatePermissionRequestObject) (apigen.CreatePermissionResponseObject, error) {
	description := ""
	set(&description, r.Body.Description)
	var out apigen.Permission
	if err := s.inDefined(ctx, r.Cli, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client) error {
		made, err := clients.DeclarePermission(ctx, tx, c, r.Body.Name, description, clientActor(by.ID))
		out = permission(made)
		return clientError(err)
	}); err != nil {
		return nil, err
	}
	return apigen.CreatePermission201JSONResponse{Body: out, Headers: apigen.CreatePermission201ResponseHeaders{
		ETag: &out.Etag, Location: location("clients/"+r.Cli+"/permissions", out.Id),
	}}, nil
}

// GetPermission returns one Permission with its ETag.
func (s *Server) GetPermission(ctx context.Context, r apigen.GetPermissionRequestObject) (apigen.GetPermissionResponseObject, error) {
	id, err := pathID("prm_", r.Prm)
	if err != nil {
		return nil, err
	}
	var out apigen.Permission
	if err := s.inUsable(ctx, r.Cli, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client) error {
		found, err := clients.GetPermission(ctx, tx, by.TenantID, c, id)
		out = permission(found)
		return clientError(err)
	}); err != nil {
		return nil, err
	}
	return apigen.GetPermission200JSONResponse{Body: out, Headers: apigen.GetPermission200ResponseHeaders{ETag: &out.Etag}}, nil
}

// UpdatePermission changes a Permission's description.
func (s *Server) UpdatePermission(ctx context.Context, r apigen.UpdatePermissionRequestObject) (apigen.UpdatePermissionResponseObject, error) {
	description := given(r.Body.Description)
	if description == nil {
		return nil, invalid(fieldError("/description", "required", "Is required"))
	}
	var out apigen.Permission
	if err := s.inPermission(ctx, r.Cli, r.Prm, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client, have clients.Permission) error {
		if err := checkTag(r.Params.IfMatch, etag(have.Version)); err != nil {
			return err
		}
		if err := clients.DescribePermission(ctx, tx, c, have, *description, clientActor(by.ID)); err != nil {
			return clientError(err)
		}
		now, err := clients.GetPermission(ctx, tx, by.TenantID, c, have.ID)
		out = permission(now)
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.UpdatePermission200JSONResponse{Body: out, Headers: apigen.UpdatePermission200ResponseHeaders{ETag: &out.Etag}}, nil
}

// DeletePermission removes a Permission and takes it from every Role.
func (s *Server) DeletePermission(ctx context.Context, r apigen.DeletePermissionRequestObject) (apigen.DeletePermissionResponseObject, error) {
	if err := s.inPermission(ctx, r.Cli, r.Prm, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client, have clients.Permission) error {
		return clients.DeletePermission(ctx, tx, c, have, clientActor(by.ID))
	}); err != nil {
		return nil, err
	}
	return apigen.DeletePermission204Response{}, nil
}

func role(r clients.Role) apigen.Role {
	out := apigen.Role{Id: "rol_" + r.ID.String(), Name: r.Name, Permissions: r.Permissions, CreatedAt: r.CreatedAt.UTC(), Etag: etag(r.Version)}
	if r.Description != "" {
		out.Description = &r.Description
	}
	return out
}

func permission(p clients.Permission) apigen.Permission {
	out := apigen.Permission{Id: "prm_" + p.ID.String(), Name: p.Name, CreatedAt: p.CreatedAt.UTC(), Etag: etag(p.Version)}
	if p.Description != "" {
		out.Description = &p.Description
	}
	return out
}

// GetClaimMappings returns the Claim Mapping the Tenant set for a Client.
func (s *Server) GetClaimMappings(ctx context.Context, r apigen.GetClaimMappingsRequestObject) (apigen.GetClaimMappingsResponseObject, error) {
	var out apigen.ClaimMappings
	if err := s.inUsable(ctx, r.Cli, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client) error {
		ms, err := clients.TenantClaimMappings(ctx, tx, by.TenantID, c.ID)
		if err != nil {
			return err
		}
		out, err = claimMappings(ms)
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.GetClaimMappings200JSONResponse{Body: out, Headers: apigen.GetClaimMappings200ResponseHeaders{ETag: &out.Etag}}, nil
}

// ReplaceClaimMappings replaces the Claim Mapping the Tenant set for a
// Client.
func (s *Server) ReplaceClaimMappings(ctx context.Context, r apigen.ReplaceClaimMappingsRequestObject) (apigen.ReplaceClaimMappingsResponseObject, error) {
	if r.Body.Data == nil { // left out it would remove them all
		return nil, invalid(fieldError("/data", "required", "Is required"))
	}
	want := make([]clients.ClaimMapping, len(r.Body.Data))
	for i, m := range r.Body.Data {
		w := clients.ClaimMapping{Claim: m.Claim, Source: clients.ClaimSource(m.Source), RequiredScope: m.RequiredScope, InAccessToken: true, InUserinfo: true}
		set(&w.SourceKey, m.SourceKey)
		set(&w.InIDToken, m.InIdToken)
		set(&w.InAccessToken, m.InAccessToken)
		set(&w.InUserinfo, m.InUserinfo)
		if m.StaticValue != nil {
			raw, err := json.Marshal(m.StaticValue)
			if err != nil {
				return nil, err
			}
			w.StaticValue = raw
		}
		want[i] = w
	}
	var out apigen.ClaimMappings
	if err := s.inUsable(ctx, r.Cli, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client) error {
		have, err := clients.LockClaimMappings(ctx, tx, by.TenantID, c)
		if err != nil {
			return clientError(err)
		}
		before, err := claimMappings(have)
		if err != nil {
			return err
		}
		if err := checkTag(r.Params.IfMatch, before.Etag); err != nil {
			return err
		}
		if err := clients.ReplaceClaimMappings(ctx, tx, by.TenantID, c, have, want, clientActor(by.ID)); err != nil {
			return mappingError(err)
		}
		now, err := clients.TenantClaimMappings(ctx, tx, by.TenantID, c.ID)
		if err != nil {
			return err
		}
		out, err = claimMappings(now)
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.ReplaceClaimMappings200JSONResponse{Body: out, Headers: apigen.ReplaceClaimMappings200ResponseHeaders{ETag: &out.Etag}}, nil
}

func mappingError(err error) error {
	bad := clientFaults("/data", err)
	if bad == nil {
		return clientError(err)
	}
	e := invalid(bad...)
	if errors.Is(err, clients.ErrReservedClaim) {
		e = &Error{Status: http.StatusUnprocessableEntity, Code: "claim_reserved", Title: "The IAM sets this claim itself", Errors: bad}
	}
	return e
}

// claimMappings has a hash of the mappings as its ETag: they are rows of
// their own, without a version of the whole.
func claimMappings(ms []clients.ClaimMapping) (apigen.ClaimMappings, error) {
	out := apigen.ClaimMappings{Data: []apigen.ClaimMapping{}}
	for _, m := range ms {
		a := apigen.ClaimMapping{
			Claim: m.Claim, Source: apigen.ClaimMappingSource(m.Source), RequiredScope: m.RequiredScope,
			InIdToken: &m.InIDToken, InAccessToken: &m.InAccessToken, InUserinfo: &m.InUserinfo,
		}
		if m.SourceKey != "" {
			a.SourceKey = &m.SourceKey
		}
		if m.StaticValue != nil {
			a.StaticValue = m.StaticValue
		}
		out.Data = append(out.Data, a)
	}
	raw, err := json.Marshal(out.Data)
	if err != nil {
		return out, err
	}
	sum := sha256.Sum256(raw)
	out.Etag = `"` + hex.EncodeToString(sum[:16]) + `"`
	return out, nil
}
