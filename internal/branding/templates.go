package branding

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/notify"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/session"
)

// Errors of message templates.
var (
	// ErrTemplateNotFound: the IAM sends no such message (OwnMessage: or the
	// Tenant has no text of its own for it).
	ErrTemplateNotFound = errors.New("branding: no such message template")
	// ErrVersionConflict: the text is not at the version a change is based on.
	ErrVersionConflict = errors.New("branding: the template was changed meanwhile")
)

// TemplateKey names one message text.
type TemplateKey struct {
	Kind    notify.Kind
	Channel notify.Channel
	Locale  string
}

// Template is the text of one message in a Tenant.
type Template struct {
	TemplateKey
	notify.Message
	Version   int64     // 0: the platform's text
	UpdatedAt time.Time // zero: the platform's text
}

// GetTemplate returns the Tenant's own text, or the platform's.
func GetTemplate(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, key TemplateKey) (Template, error) {
	if !slices.Contains(TemplateKinds, key.Kind) {
		return Template{}, ErrTemplateNotFound
	}
	platform, ok := notify.DefaultIn(key.Kind, key.Channel, key.Locale)
	if !ok {
		return Template{}, ErrTemplateNotFound
	}
	r, err := dbgen.New(tx).GetStoredTemplate(ctx, dbgen.GetStoredTemplateParams{
		TenantID: tenantID, Kind: string(key.Kind), Channel: string(key.Channel), Locale: key.Locale,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Template{TemplateKey: key, Message: platform}, nil
	}
	if err != nil {
		return Template{}, fmt.Errorf("branding: get template: %w", err)
	}
	return Template{key, notify.Message{Subject: r.Subject.String, Body: r.Body}, r.Version, r.UpdatedAt.Time}, nil
}

// OwnMessage returns the Tenant's own text, or ErrTemplateNotFound if it has
// none.
func OwnMessage(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, key TemplateKey) (notify.Message, error) {
	t, err := GetTemplate(ctx, tx, tenantID, key)
	if err == nil && t.Version == 0 {
		err = ErrTemplateNotFound
	}
	return t.Message, err
}

// SetTemplate replaces the text that is at version basedOn with the
// Tenant's own and audits it; the same text changes nothing. A text that
// cannot be sent is notify.ErrBadTemplate.
func SetTemplate(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, key TemplateKey, m notify.Message, basedOn int64, by audit.Actor) (Template, error) {
	before, err := GetTemplate(ctx, tx, tenantID, key)
	if err != nil {
		return Template{}, err
	}
	if before.Version != basedOn {
		return Template{}, ErrVersionConflict
	}
	if err := m.Validate(key.Kind, key.Channel); err != nil {
		return Template{}, err
	}
	if before.Version > 0 && before.Message == m {
		return before, nil
	}
	r, err := dbgen.New(tx).SaveTemplate(ctx, dbgen.SaveTemplateParams{
		ID: uuid.Must(uuid.NewV7()), TenantID: tenantID, Kind: string(key.Kind), Channel: string(key.Channel), Locale: key.Locale,
		Subject: pgtype.Text{String: m.Subject, Valid: key.Channel == notify.ChannelEmail}, Body: m.Body, BasedOn: basedOn,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Template{}, ErrVersionConflict
	}
	if err != nil {
		return Template{}, fmt.Errorf("branding: save template: %w", err)
	}
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &tenantID, Action: "template.updated", TargetType: "tenant", TargetID: &tenantID, Result: audit.Success,
		Details: map[string]any{"kind": string(key.Kind), "channel": string(key.Channel), "locale": key.Locale, "version": r.Version,
			"subject": m.Subject, "body": m.Body},
	}); err != nil {
		return Template{}, fmt.Errorf("branding: %w", err)
	}
	return Template{key, m, r.Version, r.UpdatedAt.Time}, nil
}

// TemplateKinds are the messages about one Tenant, which it can have texts of
// its own for. The others are about the Account, or go to Tenant Admins on
// behalf of the platform, and always have the platform's.
var TemplateKinds = []notify.Kind{notify.KindCode, notify.KindInvitation,
	notify.NoticeKind(session.NoticeMembershipAssigned), notify.NoticeKind(session.NoticeMembershipSuspended), notify.NoticeKind(session.NoticeMembershipRemoved),
	notify.NoticeKind(session.NoticeTenantAccessRevoked), notify.NoticeKind(session.NoticeTenantAdminGranted), notify.NoticeKind(session.NoticeTenantAdminRevoked)}

// RecordTest audits that a message is about to be sent to a Tenant Admin to
// try its text out.
func RecordTest(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, t Template, accountID uuid.UUID, by audit.Actor) error {
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &tenantID, Action: "template.tested", TargetType: "account", TargetID: &accountID, SubjectAccountID: &accountID, Result: audit.Success,
		Details: map[string]any{"kind": string(t.Kind), "channel": string(t.Channel), "locale": t.Locale, "version": t.Version},
	}); err != nil {
		return fmt.Errorf("branding: %w", err)
	}
	return nil
}
