package onboarding

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/contact"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/locale"
	"github.com/fireab/iam/internal/notify"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/tenancy"
)

// InvitePath is where an Invitation's link leads, followed by its token
// (docs/04 F8).
const InvitePath = "/invite/"

// Sender sends Invitations. The worker runs it on tenancy.EventInvitationSend.
type Sender struct {
	pool     *db.Pool
	contact  *contact.Service
	policies *policy.Resolver
	issuer   string
}

// NewSender returns a Sender. issuer is IAM_ISSUER, which links start with.
func NewSender(pool *db.Pool, c *contact.Service, issuer string) *Sender {
	return &Sender{pool: pool, contact: c, policies: policy.NewResolver(pool, nil), issuer: strings.TrimSuffix(issuer, "/")}
}

// Handle is the outbox handler. Each message has a new link, made once the
// limits let it leave and committed before it does, so a link that arrives works; if a message arrives
// twice, the last one counts. An Invitation that is closed meanwhile or
// cannot be sent at all is dropped, anything else retried.
func (s *Sender) Handle(ctx context.Context, tx pgx.Tx, d events.Delivery) error {
	var p struct {
		InvitationID uuid.UUID `json:"invitation_id"`
	}
	if err := json.Unmarshal(d.Payload, &p); err != nil {
		return fmt.Errorf("onboarding: malformed event: %w", err)
	}
	if d.TenantID == nil {
		return errors.New("onboarding: malformed event: no tenant")
	}
	inv, err := tenancy.InvitationToSend(ctx, tx, *d.TenantID, p.InvitationID)
	if errors.Is(err, tenancy.ErrInvitationClosed) {
		return nil
	}
	if err != nil {
		return err
	}
	to := contact.To{AccountID: inv.AccountID, Kind: identity.KindEmail, Value: inv.Identifier}
	from := contact.Origin{TenantID: inv.TenantID, About: inv.TenantID, By: audit.Actor{Type: audit.ActorSystem}}
	pol, err := s.policies.Tenant(ctx, inv.TenantID)
	if err != nil {
		return fmt.Errorf("onboarding: %w", err)
	}
	from.Locale = cmp.Or(inv.Locale, pol.Locale())
	if inv.Channel == string(notify.ChannelSMS) {
		to.Kind, from.SMS = identity.KindPhone, pol.SMS
	}
	err = s.contact.MessageWith(ctx, to, from, notify.KindInvitation, func(ctx context.Context) (any, error) {
		var token string
		err := s.pool.InTenantTx(ctx, inv.TenantID, func(tx pgx.Tx) error {
			var err error
			token, err = tenancy.RenewInvitationToken(ctx, tx, inv.TenantID, inv.ID)
			return err
		})
		return notify.InvitationData{
			Tenant: pol.ShownName(inv.TenantName), URL: s.issuer + InvitePath + token,
			Expires: locale.Minute(from.Locale, inv.ExpiresAt),
		}, err
	})
	if errors.Is(err, tenancy.ErrInvitationClosed) {
		return nil // in between
	}
	if aerr := s.pool.InTenantTx(ctx, inv.TenantID, func(tx pgx.Tx) error {
		return tenancy.RecordInvitationSend(ctx, tx, inv.TenantID, inv.ID, inv.Channel, err)
	}); aerr != nil && err != nil {
		return errors.Join(err, aerr)
	} else if aerr != nil {
		// Retrying would send the message twice and end the link just sent.
		slog.ErrorContext(ctx, "invitation sent, but not recorded", "invitation_id", inv.ID, "err", aerr)
	}
	if errors.Is(err, contact.ErrUnavailable) || errors.Is(err, contact.ErrCountry) {
		slog.WarnContext(ctx, "invitation not sent", "invitation_id", inv.ID, "err", err)
		return nil
	}
	return err
}
