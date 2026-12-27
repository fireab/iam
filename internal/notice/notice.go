// Package notice sends Accounts the notices about their own security: a
// password reset, and what a Platform Admin did to them (docs/04 F10, F12;
// docs/08 §6). The worker runs it on the outbox.
package notice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/contact"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/notify"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/session"
)

// Sender delivers session.EventSecurityNotice events.
type Sender struct {
	pool    *db.Pool
	contact *contact.Service
}

// New returns a Sender.
func New(pool *db.Pool, c *contact.Service) *Sender { return &Sender{pool: pool, contact: c} }

// Handle is the outbox handler. The notice goes to the Account's email in
// the Account's language, or by SMS if it has only a phone. One that can
// never be sent (no verified Identifier, no provider, no Tenant that sends
// SMS there) is logged and dropped; other failures are retried, so a notice
// may arrive twice.
func (s *Sender) Handle(ctx context.Context, tx pgx.Tx, d events.Delivery) error {
	var p struct {
		AccountID uuid.UUID `json:"account_id"`
		Notice    string    `json:"notice"`
		Reason    string    `json:"reason"`
	}
	if err := json.Unmarshal(d.Payload, &p); err != nil {
		return fmt.Errorf("notice: malformed event: %w", err)
	}
	if !slices.Contains(session.Notices, p.Notice) {
		return fmt.Errorf("notice: unknown notice %q", p.Notice)
	}
	acc, err := identity.GetAccount(ctx, tx, p.AccountID)
	if errors.Is(err, identity.ErrNotFound) {
		return nil // deleted meanwhile
	}
	if err != nil {
		return err
	}
	idents, err := identity.ListIdentifiers(ctx, tx, p.AccountID)
	if err != nil {
		return err
	}
	data := notify.NoticeData{Reason: p.Reason}
	if d.TenantID != nil {
		t, err := dbgen.New(tx).GetTenant(ctx, *d.TenantID)
		if err != nil {
			return fmt.Errorf("notice: get tenant: %w", err)
		}
		data.Tenant = t.Name
	}

	to := contact.To{AccountID: acc.ID}
	for _, kind := range []identity.Kind{identity.KindEmail, identity.KindPhone} {
		if i, ok := identity.Preferred(idents, kind); ok && i.Verified() && to.Value == "" {
			to.Kind, to.Value = kind, i.Value
		}
	}
	c := contact.Origin{Locale: acc.Locale, By: audit.Actor{Type: audit.ActorSystem}}
	err = contact.ErrUnavailable
	if to.Value != "" {
		err = nil
	}
	if to.Kind == identity.KindPhone {
		c, err = s.contact.Payer(ctx, to, c)
	}
	if err == nil {
		err = s.contact.Message(ctx, to, c, notify.NoticeKind(p.Notice), data)
	}
	if errors.Is(err, contact.ErrUnavailable) || errors.Is(err, contact.ErrCountry) {
		slog.WarnContext(ctx, "security notice not sent", "account_id", acc.ID, "notice", p.Notice, "err", err)
		return nil
	}
	return err
}
