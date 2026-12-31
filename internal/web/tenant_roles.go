package web

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/httpapi"
	"github.com/fireab/iam/internal/httpapi/apigen"
)

// usedClient names a Client the Tenant uses: its own or an enabled Platform
// Client, whose Roles and Permissions the Platform defines.
type usedClient struct {
	ID, Name string
	Platform bool
}

func (l *Login) usedClient(v tenantConsoleView) (usedClient, error) {
	c, err := l.ownClient(v)
	if err == nil {
		return usedClient{ID: c.Id, Name: c.Name}, nil
	}
	if !errors.Is(err, httpapi.ErrNotFound) {
		return usedClient{}, err
	}
	all, err := l.platformClients(v)
	if err != nil {
		return usedClient{}, err
	}
	for _, p := range all {
		if p.Id == v.id() && p.Enabled {
			return usedClient{ID: p.Id, Name: p.Name, Platform: true}, nil
		}
	}
	return usedClient{}, httpapi.ErrNotFound
}

// Roles and Permissions.

type rolesData struct {
	Client      usedClient
	Roles       []apigen.Role
	Permissions []apigen.Permission
}

func (l *Login) showRoles(v tenantConsoleView, f tenantFault) {
	ctx := v.r.Context()
	var d rolesData
	var err error
	if d.Client, err = l.usedClient(v); err == nil {
		d.Roles, err = everyRow(func(limit int, cursor *string) ([]apigen.Role, nullable.Nullable[string], error) {
			page, err := answer[apigen.ListRoles200JSONResponse](l.cfg.API.ListRoles(ctx, apigen.ListRolesRequestObject{Cli: v.id(), Params: apigen.ListRolesParams{Limit: &limit, Cursor: cursor}}))
			return page.Data, page.NextCursor, err
		})
	}
	if err == nil {
		d.Permissions, err = everyRow(func(limit int, cursor *string) ([]apigen.Permission, nullable.Nullable[string], error) {
			page, err := answer[apigen.ListPermissions200JSONResponse](l.cfg.API.ListPermissions(ctx, apigen.ListPermissionsRequestObject{Cli: v.id(), Params: apigen.ListPermissionsParams{Limit: &limit, Cursor: cursor}}))
			return page.Data, page.NextCursor, err
		})
	}
	if err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	l.tenantSection(v, tenantClients, "roles", "console.roles.title", f, d)
}

func (v tenantConsoleView) sub() string { return v.r.PathValue("sub") }

func (v tenantConsoleView) rolesDone(what string) string {
	return v.url(tenantClients, v.id(), "roles") + "?done=" + what
}

func (l *Login) roleCreate(v tenantConsoleView) (string, error) {
	permissions := choices[string](v, "permissions")
	_, err := l.cfg.API.CreateRole(v.r.Context(), apigen.CreateRoleRequestObject{Cli: v.id(),
		Body: &apigen.RoleCreate{Name: v.text("name"), Description: v.given("description"), Permissions: &permissions}})
	return v.rolesDone("saved"), err
}

func (l *Login) roleUpdate(v tenantConsoleView) (string, error) {
	permissions := choices[string](v, "permissions")
	_, err := l.cfg.API.UpdateRole(v.r.Context(), apigen.UpdateRoleRequestObject{Cli: v.id(), Rol: v.sub(), Params: apigen.UpdateRoleParams{IfMatch: v.etag()},
		Body: &apigen.RoleUpdate{Description: v.orNull("description"), Permissions: &permissions}})
	return v.rolesDone("saved"), err
}

func (l *Login) roleDelete(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.DeleteRole(v.r.Context(), apigen.DeleteRoleRequestObject{Cli: v.id(), Rol: v.sub()})
	return v.rolesDone("deleted"), err
}

func (l *Login) permissionCreate(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.CreatePermission(v.r.Context(), apigen.CreatePermissionRequestObject{Cli: v.id(),
		Body: &apigen.PermissionCreate{Name: v.text("name"), Description: v.given("description")}})
	return v.rolesDone("saved"), err
}

func (l *Login) permissionUpdate(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.UpdatePermission(v.r.Context(), apigen.UpdatePermissionRequestObject{Cli: v.id(), Prm: v.sub(),
		Params: apigen.UpdatePermissionParams{IfMatch: v.etag()}, Body: &apigen.PermissionUpdate{Description: v.orNull("description")}})
	return v.rolesDone("saved"), err
}

func (l *Login) permissionDelete(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.DeletePermission(v.r.Context(), apigen.DeletePermissionRequestObject{Cli: v.id(), Prm: v.sub()})
	return v.rolesDone("deleted"), err
}

// Claim Mapping. The operation replaces all of a Client's, so each form sends
// the others as they are, under the ETag its page had.

type claimRow struct {
	apigen.ClaimMapping
	From string // the source with its key or value
	In   []string
}

type claimsData struct {
	Client  usedClient
	Rows    []claimRow
	Etag    string
	Sources []string
}

func (l *Login) claimMappings(v tenantConsoleView) (apigen.ClaimMappings, error) {
	out, err := answer[apigen.GetClaimMappings200JSONResponse](l.cfg.API.GetClaimMappings(v.r.Context(), apigen.GetClaimMappingsRequestObject{Cli: v.id()}))
	return out.Body, err
}

func (l *Login) showClaims(v tenantConsoleView, f tenantFault) {
	c, err := l.usedClient(v)
	var have apigen.ClaimMappings
	if err == nil {
		have, err = l.claimMappings(v)
	}
	if err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	d := claimsData{Client: c, Etag: have.Etag}
	for _, s := range []clients.ClaimSource{clients.SourceAttribute, clients.SourceProfile, clients.SourceRoles, clients.SourcePermissions, clients.SourceStatic} {
		d.Sources = append(d.Sources, string(s))
	}
	for _, m := range have.Data {
		row := claimRow{ClaimMapping: m, From: string(m.Source)}
		if m.SourceKey != nil {
			row.From += ": " + *m.SourceKey
		}
		if m.StaticValue != nil {
			if raw, err := json.Marshal(m.StaticValue); err == nil {
				row.From += ": " + string(raw)
			}
		}
		for _, in := range []struct {
			name string
			on   *bool
		}{{"access token", m.InAccessToken}, {"ID token", m.InIdToken}, {"userinfo", m.InUserinfo}} {
			if in.on != nil && *in.on {
				row.In = append(row.In, in.name)
			}
		}
		d.Rows = append(d.Rows, row)
	}
	l.tenantSection(v, tenantClients, "claims", "console.claims.title", f, d)
}

func (l *Login) claimsReplace(v tenantConsoleView, want []apigen.ClaimMapping) (string, error) {
	_, err := l.cfg.API.ReplaceClaimMappings(v.r.Context(), apigen.ReplaceClaimMappingsRequestObject{Cli: v.id(),
		Params: apigen.ReplaceClaimMappingsParams{IfMatch: v.etag()}, Body: &apigen.ClaimMappingsUpdate{Data: want}})
	return v.url(tenantClients, v.id(), "claims") + "?done=saved", err
}

func (l *Login) claimAdd(v tenantConsoleView) (string, error) {
	have, err := l.claimMappings(v)
	if err != nil {
		return "", err
	}
	access, id, userinfo := v.checked("in_access_token"), v.checked("in_id_token"), v.checked("in_userinfo")
	m := apigen.ClaimMapping{Claim: v.text("claim"), Source: apigen.ClaimMappingSource(v.text("source")), RequiredScope: v.text("required_scope"),
		InAccessToken: &access, InIdToken: &id, InUserinfo: &userinfo}
	value := v.text("value")
	switch clients.ClaimSource(m.Source) {
	case clients.SourceStatic:
		// JSON, or else a text.
		m.StaticValue = value
		if json.Valid([]byte(value)) {
			m.StaticValue = json.RawMessage(value)
		}
	case clients.SourceAttribute, clients.SourceProfile:
		m.SourceKey = &value
	}
	return l.claimsReplace(v, append(have.Data, m))
}

func (l *Login) claimRemove(v tenantConsoleView) (string, error) {
	have, err := l.claimMappings(v)
	if err != nil {
		return "", err
	}
	want := slices.DeleteFunc(have.Data, func(m apigen.ClaimMapping) bool { return m.Claim == v.r.PostFormValue("claim") })
	return l.claimsReplace(v, want)
}
