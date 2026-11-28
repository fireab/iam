package events_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db/dbtest"
)

// docs/02-architecture.md §3: every state change writes its audit event and
// outbox event in the same transaction, so both or neither exist.
func TestAuditAndOutboxCommitTogether(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	tenant := uuid.New()

	write := func(commit bool) error {
		return d.Pool.InTenantTx(ctx, tenant, func(tx pgx.Tx) error {
			if _, err := audit.Append(ctx, tx, audit.Event{
				TenantID: &tenant, ActorType: audit.ActorSystem, Action: "membership.created", Result: audit.Success,
			}); err != nil {
				return err
			}
			if _, err := events.Publish(ctx, tx, events.Event{TenantID: &tenant, Type: "membership.created", Payload: map[string]string{"x": "y"}}); err != nil {
				return err
			}
			if !commit {
				return errors.New("abort")
			}
			return nil
		})
	}
	if err := write(true); err != nil {
		t.Fatal(err)
	}
	_ = write(false)

	_ = d.Pool.InTenantTx(ctx, tenant, func(tx pgx.Tx) error {
		var auditN, outboxN int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&auditN); err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM outbox_events`).Scan(&outboxN); err != nil {
			t.Fatal(err)
		}
		if auditN != 1 || outboxN != 1 {
			t.Errorf("audit=%d outbox=%d, want 1 and 1 (the rolled-back pair must leave nothing)", auditN, outboxN)
		}
		return nil
	})
}
