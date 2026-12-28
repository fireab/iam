package tenancy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// EventInvitationSend asks the worker to send an Invitation's message. It is
// internal, never a webhook.
const EventInvitationSend = "invitation.send"

// ErrInvitationClosed means an Invitation is no longer pending, or expired.
var ErrInvitationClosed = errors.New("tenancy: invitation is not open")

// NewInvitation describes the Invitation of a pending Membership.
type NewInvitation struct {
	Membership Membership
	Channel    string // email or sms
	Method     string // the Onboarding Method
	// Identifier (normalised) and Profile are what the request gave, and
	// all of the person the Tenant is shown until they accept.
	Identifier string
	Profile    map[string]string
	TTL        time.Duration
}

// Invite creates the Invitation in tx, scoped to the Tenant, and queues its
// message. Its audit event is the Membership's (membership.invited).
func Invite(ctx context.Context, tx pgx.Tx, in NewInvitation, by audit.Actor) (uuid.UUID, error) {
	profile, err := json.Marshal(in.Profile)
	if err != nil {
		return uuid.Nil, fmt.Errorf("tenancy: invitation profile: %w", err)
	}
	if in.Profile == nil {
		profile = []byte("{}")
	}
	row, err := dbgen.New(tx).InsertInvitation(ctx, dbgen.InsertInvitationParams{
		ID: uuid.Must(uuid.NewV7()), TenantID: in.Membership.TenantID, MembershipID: in.Membership.ID,
		Channel: in.Channel, OnboardingMethod: in.Method, Identifier: in.Identifier, Profile: profile,
		TtlSeconds: in.TTL.Seconds(), InvitedBy: nullUUID(by.ID),
	})
	if err != nil {
		return uuid.Nil, fmt.Errorf("tenancy: insert invitation: %w", err)
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: &row.TenantID, Type: EventInvitationSend,
		Payload: map[string]any{"invitation_id": row.ID}}); err != nil {
		return uuid.Nil, fmt.Errorf("tenancy: %w", err)
	}
	return row.ID, nil
}

// InvitationMessage is what sending an Invitation needs.
type InvitationMessage struct {
	ID         uuid.UUID
	TenantID   uuid.UUID
	TenantName string
	AccountID  uuid.UUID
	Locale     string // the Account's
	Channel    string
	Identifier string
	ExpiresAt  time.Time
}

// InvitationToSend returns an open Invitation, or ErrInvitationClosed.
func InvitationToSend(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID) (InvitationMessage, error) {
	r, err := dbgen.New(tx).GetInvitationToSend(ctx, dbgen.GetInvitationToSendParams{ID: id, TenantID: tenantID})
	if errors.Is(err, pgx.ErrNoRows) {
		return InvitationMessage{}, ErrInvitationClosed
	}
	if err != nil {
		return InvitationMessage{}, fmt.Errorf("tenancy: get invitation: %w", err)
	}
	return InvitationMessage{
		ID: r.ID, TenantID: r.TenantID, TenantName: r.TenantName, AccountID: r.AccountID, Locale: r.Locale,
		Channel: r.Channel, Identifier: r.Identifier, ExpiresAt: r.ExpiresAt.Time,
	}, nil
}

// RenewInvitationToken gives the Invitation a new link token, 256 random
// bits of which only the hash is stored; the earlier one stops working.
func RenewInvitationToken(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID) (string, error) {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw) // never fails (Go 1.24+)
	t := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(t))
	n, err := dbgen.New(tx).SetInvitationToken(ctx, dbgen.SetInvitationTokenParams{ID: id, TenantID: tenantID, TokenHash: sum[:]})
	if err != nil {
		return "", fmt.Errorf("tenancy: set invitation token: %w", err)
	}
	if n == 0 {
		return "", ErrInvitationClosed
	}
	return t, nil
}

// RecordInvitationSend audits one try to send the Invitation's message
// (invitation.sent or invitation.send_failed), without naming the Account.
// tx is for this alone: the record survives a failed handler
// (docs/02 §3).
func RecordInvitationSend(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID, channel string, sendErr error) error {
	e := audit.Event{
		TenantID: &tenantID, Action: "invitation.sent", TargetType: "invitation", TargetID: &id,
		Result: audit.Success, Details: map[string]any{"channel": channel},
	}
	if sendErr != nil {
		e.Action, e.Result = "invitation.send_failed", audit.Failure
	} else if err := dbgen.New(tx).MarkInvitationSent(ctx, dbgen.MarkInvitationSentParams{ID: id, TenantID: tenantID}); err != nil {
		return fmt.Errorf("tenancy: mark invitation sent: %w", err)
	}
	if _, err := audit.AppendBy(ctx, tx, audit.Actor{Type: audit.ActorSystem}, e); err != nil {
		return fmt.Errorf("tenancy: %w", err)
	}
	return nil
}
