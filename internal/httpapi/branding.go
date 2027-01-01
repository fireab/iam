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

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/branding"
	"github.com/fireab/iam/internal/contact"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/notify"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/tenancy"
)

// GetBranding returns the branding section of the Tenant Policy.
func (s *Server) GetBranding(ctx context.Context, _ apigen.GetBrandingRequestObject) (apigen.GetBrandingResponseObject, error) {
	var out apigen.Branding
	if err := s.inTenant(ctx, func(tx pgx.Tx, by Caller) error {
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
	if err := s.inTenant(ctx, func(tx pgx.Tx, by Caller) error {
		st, err := policy.LockTenant(ctx, tx, by.TenantID)
		if err != nil {
			return err
		}
		if err := checkTag(r.Params.IfMatch, etag(int64(st.Version))); err != nil {
			return err
		}
		p := st.Policy
		p.Branding = brandingSection(*r.Body)
		if _, err := policy.SetTenant(ctx, tx, by.Actor, by.TenantID, p); err != nil {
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
		out.Branding = apigen.BrandingUpdate{DisplayName: b.DisplayName, LogoAssetId: b.LogoAssetID, PrimaryColor: b.PrimaryColor, AccentColor: b.AccentColor, DefaultLocale: b.DefaultLocale}
	}
	return out
}

// brandingError words the faults of the branding section with pointers into
// this body. Any other fault is the rest of the Tenant Policy's.
func brandingSection(b apigen.BrandingUpdate) *policy.Branding {
	if b == (apigen.BrandingUpdate{}) {
		return nil
	}
	return &policy.Branding{DisplayName: b.DisplayName, LogoAssetID: b.LogoAssetId, PrimaryColor: b.PrimaryColor, AccentColor: b.AccentColor, DefaultLocale: b.DefaultLocale}
}

// CheckBranding refuses what ReplaceBranding would, but for a logo that is
// not there: to be asked before a new one is uploaded.
func CheckBranding(b apigen.BrandingUpdate) error {
	if err := policy.ValidateTenant(policy.Policy{Branding: brandingSection(b)}); err != nil {
		return brandingError(err)
	}
	return nil
}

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
	if err := s.inTenant(ctx, func(tx pgx.Tx, by Caller) error {
		a, err := branding.Upload(ctx, tx, by.TenantID, contentType, recoded, by.Actor)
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
	if err := s.inTenant(ctx, func(tx pgx.Tx, by Caller) error {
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

// messageOf is a text that was sent in, within its bounds.
func messageOf(b *apigen.TemplateUpdate) (notify.Message, error) {
	m := notify.Message{Body: b.Body}
	set(&m.Subject, given(b.Subject))
	var bad fieldErrors
	if utf8.RuneCountInString(m.Subject) > maxSubject {
		bad.add("/subject", "invalid_length", "Must have at most 200 characters")
	}
	if n := utf8.RuneCountInString(m.Body); n < 1 || n > maxText {
		bad.add("/body", "invalid_length", "Must have 1 to 10000 characters")
	}
	return m, bad.err()
}

// ReplaceTemplate gives the Tenant its own text for a message.
func (s *Server) ReplaceTemplate(ctx context.Context, r apigen.ReplaceTemplateRequestObject) (apigen.ReplaceTemplateResponseObject, error) {
	key := branding.TemplateKey{Kind: notify.Kind(r.Kind), Channel: notify.Channel(r.Channel), Locale: string(r.Locale)}
	m, err := messageOf(r.Body)
	if err != nil {
		return nil, err
	}
	var out apigen.Template
	if err := s.inTenant(ctx, func(tx pgx.Tx, by Caller) error {
		t, err := branding.GetTemplate(ctx, tx, by.TenantID, key)
		if err != nil {
			return templateError(err)
		}
		if err := checkTag(r.Params.IfMatch, etag(t.Version)); err != nil {
			return err
		}
		if _, _, err := fillIn(ctx, tx, by.TenantID, key, m); err != nil {
			return templateError(err)
		}
		t, err = branding.SetTemplate(ctx, tx, by.TenantID, key, m, t.Version, by.Actor)
		out = template(t)
		return templateError(err)
	}); err != nil {
		return nil, err
	}
	return apigen.ReplaceTemplate200JSONResponse{Body: out, Headers: apigen.ReplaceTemplate200ResponseHeaders{ETag: &out.Etag}}, nil
}

// PreviewTemplate fills a text in with made-up data. Nothing is saved.
func (s *Server) PreviewTemplate(ctx context.Context, r apigen.PreviewTemplateRequestObject) (apigen.PreviewTemplateResponseObject, error) {
	key := branding.TemplateKey{Kind: notify.Kind(r.Kind), Channel: notify.Channel(r.Channel), Locale: string(r.Locale)}
	m, err := messageOf(r.Body)
	if err != nil {
		return nil, err
	}
	var subject, body string
	if err := s.inTenant(ctx, func(tx pgx.Tx, by Caller) error {
		if _, err := branding.GetTemplate(ctx, tx, by.TenantID, key); err != nil {
			return templateError(err)
		}
		var err error
		subject, body, err = fillIn(ctx, tx, by.TenantID, key, m)
		return templateError(err)
	}); err != nil {
		return nil, err
	}
	out := apigen.TemplatePreview{Subject: nullable.NewNullNullable[string](), Body: body}
	if key.Channel == notify.ChannelEmail {
		out.Subject = nullable.NewNullableWithValue(subject)
	}
	return apigen.PreviewTemplate200JSONResponse(out), nil
}

// fillIn is the text as it would be sent, with made-up data and the Tenant's
// shown name, or why it cannot be.
func fillIn(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, key branding.TemplateKey, m notify.Message) (subject, body string, err error) {
	if err := m.Validate(key.Kind, key.Channel); err != nil {
		return "", "", err
	}
	_, name, err := policyAndName(ctx, tx, tenantID)
	if err != nil {
		return "", "", err
	}
	subject, body, err = m.Render(notify.Sample(key.Kind, key.Locale, name))
	if err == nil && key.Channel == notify.ChannelSMS {
		err = notify.CheckSMS(body) // the name may be longer than the sample's
	}
	return subject, body, err
}

// policyAndName is the Tenant's Policy, over the platform's, and its shown name.
func policyAndName(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) (policy.Policy, string, error) {
	st, err := policy.GetTenant(ctx, tx, tenantID)
	if err != nil {
		return policy.Policy{}, "", err
	}
	t, err := tenancy.GetTenant(ctx, tx, tenantID)
	return policy.Overlay(policy.Defaults(), st.Policy), st.Policy.ShownName(t.Name), err
}

// TestTemplate sends the saved text, filled in with made-up data, to a Tenant
// Admin: to nobody else, or it would be a way to send anyone anything.
func (s *Server) TestTemplate(ctx context.Context, r apigen.TestTemplateRequestObject) (apigen.TestTemplateResponseObject, error) {
	key := branding.TemplateKey{Kind: notify.Kind(r.Kind), Channel: notify.Channel(r.Channel), Locale: string(r.Locale)}
	to := contact.To{Kind: identity.KindEmail}
	if key.Channel == notify.ChannelSMS {
		to.Kind = identity.KindPhone
	}
	if !s.Contact.Sends(to.Kind) {
		return nil, &Error{Status: http.StatusConflict, Code: "cannot_send", Title: "The IAM does not send on this channel"}
	}
	notAdmin := invalid(fieldError("/member_id", "not_tenant_admin", "Must be an active Tenant Admin of this Tenant"))
	id, err := pathID("mem_", r.Body.MemberId)
	if err != nil {
		return nil, notAdmin
	}
	var from contact.Origin
	var data any
	if err := s.inTenant(ctx, func(tx pgx.Tx, by Caller) error {
		t, err := branding.GetTemplate(ctx, tx, by.TenantID, key)
		if err != nil {
			return templateError(err)
		}
		m, err := tenancy.GetMember(ctx, tx, by.TenantID, id)
		if errors.Is(err, tenancy.ErrMembershipNotFound) || err == nil && (!m.TenantAdmin || m.Status != tenancy.MembershipActive) {
			return notAdmin
		}
		if err != nil {
			return err
		}
		idents, err := identity.ListIdentifiers(ctx, tx, m.AccountID)
		if err != nil {
			return err
		}
		to.AccountID = m.AccountID
		if i, ok := identity.Preferred(idents, to.Kind); ok && i.Verified() {
			to.Value = i.Value
		}
		if to.Value == "" {
			return &Error{Status: http.StatusConflict, Code: "cannot_send", Title: "The Tenant Admin has no verified address for this channel"}
		}
		p, name, err := policyAndName(ctx, tx, by.TenantID)
		if err != nil {
			return err
		}
		from = contact.Origin{TenantID: by.TenantID, About: by.TenantID, SMS: p.SMS, Locale: key.Locale, Test: true, By: by.Actor}
		data = notify.Sample(key.Kind, key.Locale, name)
		return branding.RecordTest(ctx, tx, by.TenantID, t, m.AccountID, by.Actor)
	}); err != nil {
		return nil, err
	}
	var limited *contact.LimitedError
	switch err := s.Contact.Message(ctx, to, from, key.Kind, data); {
	case errors.As(err, &limited):
		return nil, &Error{Status: http.StatusTooManyRequests, Code: "rate_limited", Title: "Too many test messages", RetryAfter: limited.RetryAfter}
	case errors.Is(err, contact.ErrCountry), errors.Is(err, contact.ErrBudget):
		return nil, &Error{Status: http.StatusConflict, Code: "cannot_send", Title: "The Tenant Policy does not allow this SMS",
			Detail: "The country is not in sms.allowed_countries, or sms.daily_budget is spent"}
	case err != nil:
		return nil, err
	}
	return apigen.TestTemplate204Response{}, nil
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
