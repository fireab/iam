package session

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// Touch records that the session entered a Tenant whose effective Policy
// has the lifetimes lt (docs/06 §4 "Session lifetimes"): it was used now,
// so its idle window starts over, and the window and the absolute lifetime
// (counted from auth_time) grow to lt where it is looser than what the
// session has (never shrink: the session may still serve a looser
// Tenant). The Tenant's own limits are checked by the
// Step-up engine before. ErrNotFound if the session is no longer active.
// The cache entry is dropped.
func (s *Store) Touch(ctx context.Context, id uuid.UUID, lt Timeouts) (Session, error) {
	lt = lt.orDefaults()
	var row dbgen.IamSession
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		row, err = dbgen.New(tx).TouchSession(ctx, dbgen.TouchSessionParams{
			ID: id, IdleTimeoutS: lt.idleSeconds(), AbsoluteS: lt.absoluteSeconds(),
		})
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, fmt.Errorf("session: touch: %w", err)
	}
	s.uncacheHash(ctx, row.TokenHash)
	return fromRow(row), nil
}

// Device is one entry of an Account's device list (GET /me/sessions,
// docs/07): an active IAM Session, without its token.
type Device struct {
	SessionID uuid.UUID
	Label     string // e.g. "Firefox on Linux"; empty when the browser is unknown
	UserAgent string
	IP        *netip.Addr
	LastSeen  time.Time
	CreatedAt time.Time
	ExpiresAt time.Time
}

// Devices lists the Account's active IAM Sessions, most recently used
// first. It reads PostgreSQL, so it does not depend on the cache.
func (s *Store) Devices(ctx context.Context, accountID uuid.UUID) ([]Device, error) {
	var rows []dbgen.IamSession
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		rows, err = dbgen.New(tx).ListAccountSessions(ctx, accountID)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("session: devices: %w", err)
	}
	out := make([]Device, 0, len(rows))
	for _, r := range rows {
		out = append(out, Device{
			SessionID: r.ID, Label: r.DeviceLabel.String, UserAgent: r.UserAgent.String, IP: r.Ip,
			LastSeen: r.LastSeenAt.Time, CreatedAt: r.CreatedAt.Time, ExpiresAt: r.ExpiresAt.Time,
		})
	}
	return out, nil
}
