package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/tenancy"
)

// ListAttributeDefinitions lists the Tenant Attributes the Tenant defines.
func (s *Server) ListAttributeDefinitions(ctx context.Context, r apigen.ListAttributeDefinitionsRequestObject) (apigen.ListAttributeDefinitionsResponseObject, error) {
	limit, after, err := pageOf(r.Params.Limit, r.Params.Cursor)
	if err != nil {
		return nil, err
	}
	var rows []tenancy.AttributeDefinition
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		var err error
		rows, err = tenancy.ListAttributeDefinitions(ctx, tx, by.TenantID, after, int32(limit)+1) // #nosec G115 -- at most maxLimit
		return err
	}); err != nil {
		return nil, err
	}
	rows, next := page(rows, limit, func(d tenancy.AttributeDefinition) uuid.UUID { return d.ID })
	out := apigen.ListAttributeDefinitions200JSONResponse{Data: []apigen.AttributeDefinition{}, NextCursor: next}
	for _, d := range rows {
		out.Data = append(out.Data, attributeDefinition(d))
	}
	return out, nil
}

// CreateAttributeDefinition defines a Tenant Attribute.
func (s *Server) CreateAttributeDefinition(ctx context.Context, r apigen.CreateAttributeDefinitionRequestObject) (apigen.CreateAttributeDefinitionResponseObject, error) {
	def := tenancy.AttributeDef{Key: r.Body.Key, Type: tenancy.AttributeType(r.Body.Type)}
	set(&def.EnumValues, r.Body.EnumValues)
	set(&def.Required, r.Body.Required)
	set(&def.UserEditable, r.Body.UserEditable)
	var out apigen.AttributeDefinition
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		id, err := tenancy.DefineAttribute(ctx, tx, by.TenantID, def, clientActor(by.ID))
		if err != nil {
			return definitionError(err)
		}
		d, err := tenancy.GetAttributeDefinition(ctx, tx, by.TenantID, id)
		out = attributeDefinition(d)
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.CreateAttributeDefinition201JSONResponse{Body: out, Headers: apigen.CreateAttributeDefinition201ResponseHeaders{
		ETag: &out.Etag, Location: location("attribute-definitions", out.Id),
	}}, nil
}

// GetAttributeDefinition returns one definition with its ETag.
func (s *Server) GetAttributeDefinition(ctx context.Context, r apigen.GetAttributeDefinitionRequestObject) (apigen.GetAttributeDefinitionResponseObject, error) {
	id, err := pathID("atr_", r.Atr)
	if err != nil {
		return nil, err
	}
	var out apigen.AttributeDefinition
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		d, err := tenancy.GetAttributeDefinition(ctx, tx, by.TenantID, id)
		out = attributeDefinition(d)
		return definitionError(err)
	}); err != nil {
		return nil, err
	}
	return apigen.GetAttributeDefinition200JSONResponse{Body: out, Headers: apigen.GetAttributeDefinition200ResponseHeaders{ETag: &out.Etag}}, nil
}

// UpdateAttributeDefinition changes a definition; its key never changes.
func (s *Server) UpdateAttributeDefinition(ctx context.Context, r apigen.UpdateAttributeDefinitionRequestObject) (apigen.UpdateAttributeDefinitionResponseObject, error) {
	id, err := pathID("atr_", r.Atr)
	if err != nil {
		return nil, err
	}
	b := r.Body
	if b.Type == nil && b.EnumValues == nil && b.Required == nil && b.UserEditable == nil {
		return nil, errNothingToChange
	}
	var out apigen.AttributeDefinition
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		d, err := tenancy.LockAttributeDefinition(ctx, tx, by.TenantID, id)
		if err != nil {
			return definitionError(err)
		}
		if err := checkTag(r.Params.IfMatch, etag(d.Version)); err != nil {
			return err
		}
		def := d.AttributeDef
		if b.Type != nil {
			if def.Type = tenancy.AttributeType(*b.Type); def.Type != tenancy.AttributeEnum {
				def.EnumValues = nil // they belonged to the earlier type
			}
		}
		set(&def.EnumValues, b.EnumValues)
		set(&def.Required, b.Required)
		set(&def.UserEditable, b.UserEditable)
		if err := tenancy.ChangeAttribute(ctx, tx, by.TenantID, def, clientActor(by.ID)); err != nil {
			return definitionError(err)
		}
		d, err = tenancy.GetAttributeDefinition(ctx, tx, by.TenantID, id)
		out = attributeDefinition(d)
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.UpdateAttributeDefinition200JSONResponse{Body: out, Headers: apigen.UpdateAttributeDefinition200ResponseHeaders{ETag: &out.Etag}}, nil
}

// DeleteAttributeDefinition removes a definition no Member has a value for.
func (s *Server) DeleteAttributeDefinition(ctx context.Context, r apigen.DeleteAttributeDefinitionRequestObject) (apigen.DeleteAttributeDefinitionResponseObject, error) {
	id, err := pathID("atr_", r.Atr)
	if err != nil {
		return nil, err
	}
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		d, err := tenancy.LockAttributeDefinition(ctx, tx, by.TenantID, id)
		if err != nil {
			return definitionError(err)
		}
		return definitionError(tenancy.DeleteAttribute(ctx, tx, by.TenantID, d.Key, clientActor(by.ID)))
	}); err != nil {
		return nil, err
	}
	return apigen.DeleteAttributeDefinition204Response{}, nil
}

func attributeDefinition(d tenancy.AttributeDefinition) apigen.AttributeDefinition {
	out := apigen.AttributeDefinition{
		Id: "atr_" + d.ID.String(), Key: d.Key, Type: apigen.AttributeType(d.Type), Required: d.Required, UserEditable: d.UserEditable,
		CreatedAt: d.CreatedAt.UTC(), UpdatedAt: d.UpdatedAt.UTC(), Etag: etag(d.Version),
	}
	if d.EnumValues != nil {
		out.EnumValues = &d.EnumValues
	}
	return out
}

func definitionError(err error) error {
	var bad *tenancy.DefinitionError
	switch {
	case errors.Is(err, tenancy.ErrAttributeNotFound):
		return ErrNotFound
	case errors.Is(err, tenancy.ErrAttributeExists):
		return errExists
	case errors.Is(err, tenancy.ErrAttributeInUse):
		return &Error{Status: http.StatusConflict, Code: "in_use", Title: "Something still depends on it", Detail: "Members have values for the attribute"}
	case errors.As(err, &bad):
		return invalid(fieldError("/"+bad.Field, "invalid_value", sentence(bad.Message)))
	}
	return err
}

var (
	errExists          = &Error{Status: http.StatusConflict, Code: "already_exists", Title: "The name is taken"}
	errNothingToChange = invalid(fieldError("", "required", "Give at least one member to change"))
)

// set copies a member of the body that was given.
func set[T any](to, from *T) {
	if from != nil {
		*to = *from
	}
}

// location is the path of a new resource.
func location(collection, id string) *string {
	s := pathPrefix + collection + "/" + id
	return &s
}
