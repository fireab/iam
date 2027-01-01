package web

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"slices"

	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/branding"
	"github.com/fireab/iam/internal/httpapi"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/locale"
	"github.com/fireab/iam/internal/notify"
	"github.com/fireab/iam/internal/tenancy"
)

// The Tenant's branding and message texts.

const (
	// logoForm bounds the branding form: an image and a few fields.
	logoForm = branding.MaxAssetSize + 64<<10
	// messageForm bounds a text of 10,000 characters: one of Ethiopic takes 9
	// bytes in a form.
	messageForm = 128 << 10
)

type brandingData struct {
	Name, Primary, Accent string // as saved
	Logo                  string // URL
	Etag                  string
	Kinds                 []notify.Kind
	Channels              []notify.Channel
	Locales               []string
	Language              string   // for Members who chose none
	Languages             []string // to choose it from
}

func (l *Login) showBranding(v tenantConsoleView, f tenantFault) {
	saved, err := answer[apigen.GetBranding200JSONResponse](l.cfg.API.GetBranding(v.r.Context(), apigen.GetBrandingRequestObject{}))
	if err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	b := saved.Body.Branding
	d := brandingData{Etag: saved.Body.Etag, Kinds: branding.TemplateKinds, Channels: []notify.Channel{notify.ChannelEmail, notify.ChannelSMS}, Locales: locale.All}
	for to, from := range map[*string]*string{&d.Name: b.DisplayName, &d.Primary: b.PrimaryColor, &d.Accent: b.AccentColor} {
		if from != nil {
			*to = *from
		}
	}
	d.Languages = locale.All
	if b.DefaultLocale != nil {
		d.Language = *b.DefaultLocale
		if !slices.Contains(d.Languages, d.Language) { // set with the API, like am-ET
			d.Languages = append(slices.Clone(d.Languages), d.Language)
		}
	}
	if b.LogoAssetId != nil {
		d.Logo = logoURL(v.tenant.ID, *b.LogoAssetId)
	}
	l.tenantSection(v, tenantBranding, "branding", "console.nav.branding", f, d)
}

// brandingSave replaces the branding, with a new logo if one is sent.
func (l *Login) brandingSave(v tenantConsoleView) (string, error) {
	ctx := v.r.Context()
	saved, err := answer[apigen.GetBranding200JSONResponse](l.cfg.API.GetBranding(ctx, apigen.GetBrandingRequestObject{}))
	if err != nil {
		return "", err
	}
	if saved.Body.Etag != v.etag() { // before an image is stored for nothing
		return "", errPageChanged
	}
	b := saved.Body.Branding
	b.DisplayName, b.PrimaryColor, b.AccentColor = v.given("display_name"), v.given("primary_color"), v.given("accent_color")
	b.DefaultLocale = v.given("default_locale")
	if err := httpapi.CheckBranding(b); err != nil {
		return "", err
	}
	raw, err := v.file("logo")
	switch {
	case err != nil:
		return "", err
	case len(raw) > 0:
		up, err := answer[apigen.UploadAsset201JSONResponse](l.cfg.API.UploadAsset(ctx,
			apigen.UploadAssetRequestObject{ContentType: http.DetectContentType(raw), Body: bytes.NewReader(raw)}))
		if err != nil {
			return "", logoRefused(err)
		}
		b.LogoAssetId = &up.Id
	case v.checked("remove_logo"):
		b.LogoAssetId = nil
	}
	_, err = l.cfg.API.ReplaceBranding(ctx, apigen.ReplaceBrandingRequestObject{Params: apigen.ReplaceBrandingParams{IfMatch: v.etag()}, Body: &b})
	return v.url(tenantBranding) + "?done=saved", err
}

// logoRefused is a refusal of the image, for the page that also has other
// fields.
func logoRefused(err error) error {
	var e *httpapi.Error
	if errors.As(err, &e) && (e.Status == http.StatusUnprocessableEntity || e.Status == http.StatusRequestEntityTooLarge) {
		return &httpapi.Error{Status: http.StatusUnprocessableEntity, Code: "logo", Title: e.Title}
	}
	return err
}

// file is an uploaded file of the form; nil if there is none.
func (v tenantConsoleView) file(field string) ([]byte, error) {
	f, _, err := v.r.FormFile(field)
	if errors.Is(err, http.ErrMissingFile) || errors.Is(err, http.ErrNotMultipart) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(f) // the form is bounded
}

type messageData struct {
	Key           branding.TemplateKey
	Subject, Body string // as saved, or as typed for a preview
	Etag          string
	Own           bool
	Updated       string
	Placeholders  []string
	Preview       *messagePreview
}

type messagePreview struct{ Subject, Body string }

// messageKey names the message of the address.
func (v tenantConsoleView) messageKey() branding.TemplateKey {
	return branding.TemplateKey{Kind: notify.Kind(v.r.PathValue("kind")), Channel: notify.Channel(v.r.PathValue("channel")), Locale: v.r.PathValue("locale")}
}

func (l *Login) showMessage(v tenantConsoleView, f tenantFault) { l.messagePage(v, f, nil) }

func (l *Login) messagePage(v tenantConsoleView, f tenantFault, preview *messagePreview) {
	key := v.messageKey()
	saved, err := answer[apigen.GetTemplate200JSONResponse](l.cfg.API.GetTemplate(v.r.Context(),
		apigen.GetTemplateRequestObject{Kind: string(key.Kind), Channel: apigen.GetTemplateParamsChannel(key.Channel), Locale: apigen.GetTemplateParamsLocale(key.Locale)}))
	if err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	d := messageData{Key: key, Body: saved.Body.Body, Etag: saved.Body.Etag, Own: saved.Body.Customized,
		Placeholders: notify.Placeholders(key.Kind), Preview: preview}
	d.Subject, _ = saved.Body.Subject.Get() // null is empty
	if at, err := saved.Body.UpdatedAt.Get(); err == nil {
		d.Updated = shownTime(v.lc, at)
	}
	if preview != nil {
		d.Subject, d.Body, d.Etag = v.r.PostFormValue("subject"), v.r.PostFormValue("body"), v.etag()
	}
	l.tenantSection(v, tenantBranding, "message", "console.message.title", f, d)
}

// messageSave saves the text, or shows what it makes.
func (l *Login) messageSave(v tenantConsoleView) (string, error) {
	key := v.messageKey()
	b := apigen.TemplateUpdate{Body: v.r.PostFormValue("body")}
	if key.Channel == notify.ChannelEmail {
		b.Subject = nullable.NewNullableWithValue(v.text("subject"))
	}
	if v.checked("preview") {
		out, err := answer[apigen.PreviewTemplate200JSONResponse](l.cfg.API.PreviewTemplate(v.r.Context(), apigen.PreviewTemplateRequestObject{
			Kind: string(key.Kind), Channel: apigen.PreviewTemplateParamsChannel(key.Channel), Locale: apigen.PreviewTemplateParamsLocale(key.Locale), Body: &b}))
		if err != nil {
			return "", err
		}
		p := messagePreview{Body: out.Body}
		p.Subject, _ = out.Subject.Get()
		l.messagePage(v, tenantFault{}, &p)
		return "", nil
	}
	_, err := l.cfg.API.ReplaceTemplate(v.r.Context(), apigen.ReplaceTemplateRequestObject{
		Kind: string(key.Kind), Channel: apigen.ReplaceTemplateParamsChannel(key.Channel), Locale: apigen.ReplaceTemplateParamsLocale(key.Locale), Params: apigen.ReplaceTemplateParams{IfMatch: v.etag()}, Body: &b})
	return v.messageURL() + "?done=saved", err
}

func (v tenantConsoleView) messageURL() string {
	key := v.messageKey()
	return v.url(tenantBranding, "messages", string(key.Kind), string(key.Channel), key.Locale)
}

// messageTest sends the saved text to whoever asks.
func (l *Login) messageTest(v tenantConsoleView) (string, error) {
	mine, err := l.cfg.Accounts.Memberships(v.r.Context(), v.c)
	if err != nil {
		return "", err
	}
	i := slices.IndexFunc(mine, func(m tenancy.OwnMembership) bool { return m.Tenant.ID == v.tenant.ID })
	if i < 0 {
		return "", httpapi.ErrNotFound
	}
	key := v.messageKey()
	_, err = l.cfg.API.TestTemplate(v.r.Context(), apigen.TestTemplateRequestObject{
		Kind: string(key.Kind), Channel: apigen.TestTemplateParamsChannel(key.Channel), Locale: apigen.TestTemplateParamsLocale(key.Locale), Body: &apigen.TemplateTest{MemberId: "mem_" + mine[i].ID.String()}})
	return v.messageURL() + "?done=message_tested", err
}
