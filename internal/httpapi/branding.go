package httpapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/branding"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/notify"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/policy"
)

// GetBranding returns the branding section of the Tenant Policy.
func (s *Server) GetBranding(ctx context.Context, _ apigen.GetBrandingRequestObject) (apigen.GetBrandingResponseObject, error) {
	var out apigen.Branding
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		st, err := policy.GetTenant(ctx, tx, by.TenantID)
		out = brandingOf(st)
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.GetBranding200JSONResponse{Body: out, Headers: apigen.GetBranding200ResponseHeaders{ETag: &out.Etag}}, nil
}

// ReplaceBranding replaces the branding section of the Tenant Policy.
func (s *Server) ReplaceBranding(ctx context.Context, r apigen.ReplaceBrandingRequestObject) (apigen.ReplaceBrandingResponseObject, error) {
	var out apigen.Branding
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		st, err := policy.LockTenant(ctx, tx, by.TenantID)
		if err != nil {
			return err
		}
		if err := checkTag(r.Params.IfMatch, etag(int64(st.Version))); err != nil {
			return err
		}
		p := st.Policy
		p.Branding = nil
		if *r.Body != (apigen.BrandingUpdate{}) {
			p.Branding = &policy.Branding{
				DisplayName: r.Body.DisplayName, LogoAssetID: r.Body.LogoAssetId, PrimaryColor: r.Body.PrimaryColor, DefaultLocale: r.Body.DefaultLocale,
			}
		}
		if _, err := policy.SetTenant(ctx, tx, clientActor(by.ID), by.TenantID, p); err != nil {
			return brandingError(err)
		}
		st, err = policy.GetTenant(ctx, tx, by.TenantID)
		out = brandingOf(st)
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.ReplaceBranding200JSONResponse{Body: out, Headers: apigen.ReplaceBranding200ResponseHeaders{ETag: &out.Etag}}, nil
}

func brandingOf(st policy.Stored) apigen.Branding {
	out := apigen.Branding{Etag: etag(int64(st.Version))}
	if b := st.Policy.Branding; b != nil {
		out.Branding = apigen.BrandingUpdate{DisplayName: b.DisplayName, LogoAssetId: b.LogoAssetID, PrimaryColor: b.PrimaryColor, DefaultLocale: b.DefaultLocale}
	}
	return out
}

// brandingError words the faults of the branding section with pointers into
// this body. Any other fault is the rest of the Tenant Policy's.
func brandingError(err error) error {
	err = policyError(err)
	var e *Error
	if !errors.As(err, &e) || e.Code != "policy_invalid" {
		return err
	}
	var bad []apigen.FieldError
	for _, f := range e.Errors {
		if at, ok := strings.CutPrefix(*f.Pointer, "/branding"); ok {
			bad = append(bad, fieldError(at, f.Code, f.Detail))
		}
	}
	if len(bad) != len(e.Errors) {
		return err
	}
	return invalid(bad...)
}

// UploadAsset stores a logo.
func (s *Server) UploadAsset(ctx context.Context, r apigen.UploadAssetRequestObject) (apigen.UploadAssetResponseObject, error) {
	raw, err := io.ReadAll(r.Body) // readBody has bounded it
	if err != nil {
		return nil, err
	}
	contentType, _, _ := mime.ParseMediaType(r.ContentType) // readBody has checked it
	recoded, err := branding.Recode(contentType, raw)
	switch {
	case errors.Is(err, branding.ErrTooLarge):
		return nil, &Error{Status: http.StatusRequestEntityTooLarge, Code: "payload_too_large", Title: "The body is too large",
			Detail: fmt.Sprintf("At most %d KB, also once the IAM has encoded the image again", branding.MaxAssetSize>>10)}
	case errors.Is(err, branding.ErrTooManyPixels):
		return nil, invalid(fieldError("", "too_many_pixels", fmt.Sprintf("Must have at most %d pixels on each side", branding.MaxSide)))
	case errors.Is(err, branding.ErrNotImage):
		return nil, invalid(fieldError("", "invalid_format", "Is not a whole image of the stated type"))
	case err != nil:
		return nil, err
	}
	var out apigen.UploadAsset201JSONResponse
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		a, err := branding.Upload(ctx, tx, by.TenantID, contentType, recoded, clientActor(by.ID))
		out = apigen.UploadAsset201JSONResponse{Id: a.Ref(), ContentType: apigen.AssetContentType(a.ContentType), Size: a.Size, CreatedAt: a.CreatedAt.UTC()}
		return err
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// GetTemplate returns the text of a message: the Tenant's own, or the
// platform's.
func (s *Server) GetTemplate(ctx context.Context, r apigen.GetTemplateRequestObject) (apigen.GetTemplateResponseObject, error) {
	key := branding.TemplateKey{Kind: notify.Kind(r.Kind), Channel: notify.Channel(r.Channel), Locale: string(r.Locale)}
	var out apigen.Template
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		t, err := branding.GetTemplate(ctx, tx, by.TenantID, key)
		out = template(t)
		return templateError(err)
	}); err != nil {
		return nil, err
	}
	return apigen.GetTemplate200JSONResponse{Body: out, Headers: apigen.GetTemplate200ResponseHeaders{ETag: &out.Etag}}, nil
}

// Bounds of a message template, in characters.
const (
	maxSubject = 200
	maxText    = 10000
)

// ReplaceTemplate gives the Tenant its own text for a message.
func (s *Server) ReplaceTemplate(ctx context.Context, r apigen.ReplaceTemplateRequestObject) (apigen.ReplaceTemplateResponseObject, error) {
	key := branding.TemplateKey{Kind: notify.Kind(r.Kind), Channel: notify.Channel(r.Channel), Locale: string(r.Locale)}
	m := notify.Message{Body: r.Body.Body}
	set(&m.Subject, given(r.Body.Subject))
	var bad fieldErrors
	if utf8.RuneCountInString(m.Subject) > maxSubject {
		bad.add("/subject", "invalid_length", "Must have at most 200 characters")
	}
	if n := utf8.RuneCountInString(m.Body); n < 1 || n > maxText {
		bad.add("/body", "invalid_length", "Must have 1 to 10000 characters")
	}
	if err := bad.err(); err != nil {
		return nil, err
	}
	var out apigen.Template
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		t, err := branding.GetTemplate(ctx, tx, by.TenantID, key)
		if err != nil {
			return templateError(err)
		}
		if err := checkTag(r.Params.IfMatch, etag(t.Version)); err != nil {
			return err
		}
		t, err = branding.SetTemplate(ctx, tx, by.TenantID, key, m, t.Version, clientActor(by.ID))
		out = template(t)
		return templateError(err)
	}); err != nil {
		return nil, err
	}
	return apigen.ReplaceTemplate200JSONResponse{Body: out, Headers: apigen.ReplaceTemplate200ResponseHeaders{ETag: &out.Etag}}, nil
}

func templateError(err error) error {
	switch {
	case errors.Is(err, branding.ErrTemplateNotFound):
		return ErrNotFound
	case errors.Is(err, branding.ErrVersionConflict):
		return errChanged
	case errors.Is(err, notify.ErrBadTemplate):
		_, why, _ := strings.Cut(err.Error(), notify.ErrBadTemplate.Error()+": ")
		return &Error{Status: http.StatusUnprocessableEntity, Code: "template_invalid", Title: "The message template cannot be used", Detail: sentence(why)}
	}
	return err
}

func template(t branding.Template) apigen.Template {
	out := apigen.Template{
		Kind: string(t.Kind), Channel: apigen.TemplateChannel(t.Channel), Locale: apigen.TemplateLocale(t.Locale), Body: t.Body,
		Customized: t.Version > 0, Etag: etag(t.Version), Subject: nullable.NewNullNullable[string](),
	}
	out.UpdatedAt.SetNull()
	if t.Channel == notify.ChannelEmail {
		out.Subject.Set(t.Subject)
	}
	if t.Version > 0 {
		out.UpdatedAt.Set(t.UpdatedAt.UTC())
	}
	return out
}
