package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/branding"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/tenancy"
)

// The look of a Tenant on the sign-in pages (docs/08 §4). A page never holds
// anything of the Tenant's but its name as text: the logo is an image the IAM
// encoded, and the style sheet is made here from two checked colours.
const (
	logoPrefix  = "/login/logo/"  // {tenant}/{asset}
	stylePrefix = "/login/brand/" // {accent}-{button}.css
)

// brand is the look of the Tenant a page is for.
type brand struct {
	Name  string
	Logo  string // URL of its logo; "" without one
	Style string // URL of its colours; "" for the platform's
}

// brandOf is the look of a Tenant; nil for uuid.Nil, no Tenant known yet. It
// is no reason to stop a sign-in: if it cannot be read, the page goes without.
func (l *Login) brandOf(ctx context.Context, tenantID uuid.UUID) *brand {
	if tenantID == uuid.Nil {
		return nil
	}
	var out brand
	if err := l.cfg.Pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		t, err := tenancy.GetTenant(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		st, err := policy.GetTenant(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		out = brandFrom(t, st.Policy)
		return nil
	}); err != nil {
		slog.WarnContext(ctx, "tenant branding", "tenant_id", tenantID, "err", err)
		return nil
	}
	return &out
}

func brandFrom(t tenancy.Tenant, p policy.Policy) brand {
	out := brand{Name: p.ShownName(t.Name)}
	b := p.Branding
	if b == nil {
		return out
	}
	if b.LogoAssetID != nil {
		out.Logo = logoURL(t.ID, *b.LogoAssetID)
	}
	button, accent := b.PrimaryColor, b.AccentColor
	if button == nil {
		button = accent
	}
	if accent == nil {
		accent = button
	}
	if accent != nil {
		out.Style = strings.ToLower(stylePrefix + (*accent)[1:] + "-" + (*button)[1:] + ".css")
	}
	return out
}

func logoURL(tenantID uuid.UUID, asset string) string {
	return logoPrefix + tenantID.String() + "/" + asset
}

// logo serves an image of a Tenant. Anyone who has its random ID may see it:
// the sign-in pages show it before anyone has signed in.
func (l *Login) logo(w http.ResponseWriter, r *http.Request) {
	tenantID, err := uuid.Parse(r.PathValue("tenant"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var contentType string
	var raw []byte
	err = l.cfg.Pool.InTenantTx(r.Context(), tenantID, func(tx pgx.Tx) error {
		var err error
		contentType, raw, err = branding.Image(r.Context(), tx, tenantID, r.PathValue("asset"))
		return err
	})
	switch {
	case errors.Is(err, branding.ErrAssetNotFound):
		http.NotFound(w, r)
	case err != nil:
		slog.ErrorContext(r.Context(), "logo", "err", err)
		http.Error(w, "", http.StatusInternalServerError)
	default:
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable") // an image never changes
		_, _ = w.Write(raw)                                                    // #nosec G705 -- a PNG or JPEG the IAM encoded, sent as such with nosniff
	}
}

var styleFile = regexp.MustCompile(`^([0-9a-f]{6})-([0-9a-f]{6})\.css$`)

// brandStyle serves the colours in its address as a style sheet, which says
// nothing about any Tenant.
func (l *Login) brandStyle(w http.ResponseWriter, r *http.Request) {
	m := styleFile.FindStringSubmatch(r.PathValue("file"))
	if m == nil {
		http.NotFound(w, r)
		return
	}
	accent := "#" + m[1]
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = fmt.Fprintf(w, ":root { --accent: %s; --button: #%s; }\n@media (prefers-color-scheme: dark) { :root { --accent: %s; } }\n", accent, m[2], policy.OnDark(accent)) // #nosec G705 -- hex digits only
}
