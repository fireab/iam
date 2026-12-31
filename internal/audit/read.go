package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// Entry is an event as it is in the log.
type Entry struct {
	Event
	ID         uuid.UUID
	Seq        int64 // its place in the chain
	OccurredAt time.Time
}

// Period is a span of time, with both ends. A zero To means it still lasts.
type Period struct{ From, To time.Time }

// Contains reports whether t is in the period.
func (p Period) Contains(t time.Time) bool {
	return !t.Before(p.From) && (p.To.IsZero() || !t.After(p.To))
}

// Mention selects the events that name an Account, within the periods the
// reader may know it.
type Mention struct {
	Account uuid.UUID
	During  []Period
}

// Query selects a page of a Tenant's log. A zero value does not filter.
type Query struct {
	From, To time.Time // From is included, To is not
	Action   string
	Result   Result
	// At most one of these two. ByAccount also finds what the Account did as a
	// Platform Admin, in any period.
	ByAccount *Mention
	ByClient  uuid.UUID
	About     *Mention // the subject
	Before    int64    // only entries with a lower Seq; 0: from the newest
	PageSize  int32
}

// List returns a page of the Tenant's log, newest first. tx is scoped to the
// Tenant. The entries name every Account as recorded: what the Tenant may not
// know is for the caller to leave out (tenancy.KnownAccounts).
func List(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, q Query) ([]Entry, error) {
	p := dbgen.ListTenantAuditEventsParams{
		ChainKey: Event{TenantID: &tenantID}.ChainKey(), TenantID: uuid.NullUUID{UUID: tenantID, Valid: true}, BeforeSeq: q.Before,
		FromTime: bound(q.From, pgtype.NegativeInfinity), ToTime: bound(q.To, pgtype.Infinity),
		Action: q.Action, Result: string(q.Result), ActorTypes: []string{}, PageSize: q.PageSize,
	}
	if q.Before == 0 {
		p.BeforeSeq = math.MaxInt64
	}
	switch {
	case q.ByAccount != nil:
		p.ActorTypes = []string{string(ActorAccount), string(ActorPlatformAdmin)}
		p.ActorID = uuid.NullUUID{UUID: q.ByAccount.Account, Valid: true}
		p.ActorFrom, p.ActorTo = bounds(q.ByAccount.During)
	case q.ByClient != uuid.Nil:
		p.ActorTypes, p.ActorID = []string{string(ActorServiceClient)}, uuid.NullUUID{UUID: q.ByClient, Valid: true}
	}
	if q.About != nil {
		p.BySubject, p.SubjectAccountID = true, uuid.NullUUID{UUID: q.About.Account, Valid: true}
		p.SubjectFrom, p.SubjectTo = bounds(q.About.During)
	}
	rows, err := dbgen.New(tx).ListTenantAuditEvents(ctx, p)
	if err != nil {
		return nil, fmt.Errorf("audit: list: %w", err)
	}
	return entries(rows)
}

// ListAbout returns every event of one action about these Accounts in the
// Tenant tx is scoped to, in no order.
func ListAbout(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, action string, accounts []uuid.UUID) ([]Entry, error) {
	rows, err := dbgen.New(tx).ListAuditEventsAbout(ctx, dbgen.ListAuditEventsAboutParams{
		TenantID: uuid.NullUUID{UUID: tenantID, Valid: true}, Action: action, Accounts: accounts,
	})
	if err != nil {
		return nil, fmt.Errorf("audit: list about accounts: %w", err)
	}
	return entries(rows)
}

// bound is t, or open for the zero time.
func bound(t time.Time, open pgtype.InfinityModifier) pgtype.Timestamptz {
	if t.IsZero() {
		return pgtype.Timestamptz{InfinityModifier: open, Valid: true}
	}
	return pgtype.Timestamptz{Time: t, Valid: true}
}

func bounds(ps []Period) (from, to []pgtype.Timestamptz) {
	for _, p := range ps {
		from, to = append(from, bound(p.From, pgtype.NegativeInfinity)), append(to, bound(p.To, pgtype.Infinity))
	}
	return from, to
}

func entries(rows []dbgen.AuditEvent) ([]Entry, error) {
	out := make([]Entry, len(rows))
	for i, r := range rows {
		e := Entry{ID: r.ID, Seq: r.Seq, OccurredAt: r.OccurredAt.Time.UTC(), Event: Event{
			TenantID: id(r.TenantID), ActorType: ActorType(r.ActorType), ActorID: id(r.ActorID), Action: r.Action,
			TargetType: r.TargetType.String, TargetID: id(r.TargetID), SubjectAccountID: id(r.SubjectAccountID),
			Result: Result(r.Result), Reason: r.Reason.String, IP: r.Ip, UserAgent: r.UserAgent.String,
		}}
		d := json.NewDecoder(bytes.NewReader(r.Details))
		d.UseNumber() // as recorded, whatever its size
		if err := d.Decode(&e.Details); err != nil {
			return nil, fmt.Errorf("audit: details of %s: %w", r.ID, err)
		}
		out[i] = e
	}
	return out, nil
}

func id(u uuid.NullUUID) *uuid.UUID {
	if !u.Valid {
		return nil
	}
	return &u.UUID
}

// GlobalQuery selects a page of every Tenant's log and the platform's
// together. A zero value does not filter.
type GlobalQuery struct {
	From, To time.Time // From is included, To is not
	Tenant   uuid.UUID
	Action   string
	Result   Result
	// At most one of these two.
	ByAccount, ByClient uuid.UUID
	About               uuid.UUID // the subject
	Before              Position
	PageSize            int32
}

// ListAll returns a page of the whole log, newest first. tx is
// platform-scoped.
func ListAll(ctx context.Context, tx pgx.Tx, q GlobalQuery) ([]Entry, error) {
	p := dbgen.ListAllAuditEventsParams{
		BeforeTime: bound(q.Before.At, pgtype.Infinity), BeforeID: q.Before.ID,
		FromTime: bound(q.From, pgtype.NegativeInfinity), ToTime: bound(q.To, pgtype.Infinity),
		TenantID: some(q.Tenant), Action: q.Action, Result: string(q.Result), ActorTypes: []string{},
		SubjectAccountID: some(q.About), PageSize: q.PageSize,
	}
	switch {
	case q.ByAccount != uuid.Nil:
		p.ActorTypes, p.ActorID = []string{string(ActorAccount), string(ActorPlatformAdmin)}, some(q.ByAccount)
	case q.ByClient != uuid.Nil:
		p.ActorTypes, p.ActorID = []string{string(ActorServiceClient)}, some(q.ByClient)
	}
	rows, err := dbgen.New(tx).ListAllAuditEvents(ctx, p)
	if err != nil {
		return nil, fmt.Errorf("audit: list all: %w", err)
	}
	return entries(rows)
}

func some(u uuid.UUID) uuid.NullUUID { return uuid.NullUUID{UUID: u, Valid: u != uuid.Nil} }
