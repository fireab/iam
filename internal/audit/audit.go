// Package audit writes and reads the append-only, hash-chained audit log
// (docs/08-security.md §1.9 and threat model "Tampering"). Every
// authentication, token issuance, admin action and security event is
// appended in the same transaction as the change it records.
//
// Each chain (one Tenant, the platform, or one Account) is a sequence where
// hash = sha256(prev_hash || canonical(row)). Editing, deleting or reordering
// a row breaks the chain, which Verify detects.
package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// ActorType says who performed an action.
type ActorType string

// The actor types.
const (
	ActorAccount       ActorType = "account"
	ActorPlatformAdmin ActorType = "platform_admin"
	ActorServiceClient ActorType = "service_client"
	ActorSystem        ActorType = "system"
)

// Result is the outcome of an action.
type Result string

// The results.
const (
	Success Result = "success"
	Failure Result = "failure"
)

// PlatformChain is the chain for events with no Tenant and no Account owner.
const PlatformChain = "platform"

// genesis is the prev_hash of the first event in a chain.
var genesis = make([]byte, sha256.Size)

// Event is one audit record. Only Action, ActorType and Result are required;
// Reason is required for Platform Admin actions.
type Event struct {
	TenantID         *uuid.UUID
	ActorType        ActorType
	ActorID          *uuid.UUID
	Action           string // e.g. "membership.created"
	TargetType       string
	TargetID         *uuid.UUID
	SubjectAccountID *uuid.UUID // whose data this is about
	Result           Result
	Reason           string
	IP               *netip.Addr
	UserAgent        string
	Details          map[string]any
}

// Actor is who performs an action, as modules pass it around before building
// the Event for it.
type Actor struct {
	Type      ActorType
	ID        *uuid.UUID
	Reason    string // required for Platform Admins
	IP        *netip.Addr
	UserAgent string
}

// Recorded identifies an appended event.
type Recorded struct {
	ID       uuid.UUID
	ChainKey string
	Seq      int64
	Hash     []byte
}

// ChainKey is the chain an event belongs to: its Tenant; else, for an
// Account's own action, that Account; else the platform chain. A Tenant Admin
// who has an Account created acts on another one.
func (e Event) ChainKey() string {
	switch {
	case e.TenantID != nil:
		return e.TenantID.String()
	case e.ActorType == ActorAccount && e.SubjectAccountID != nil && (e.ActorID == nil || *e.ActorID == *e.SubjectAccountID):
		return "account:" + e.SubjectAccountID.String()
	default:
		return PlatformChain
	}
}

func (e Event) validate() error {
	var errs []error
	if e.Action == "" {
		errs = append(errs, errors.New("action is required"))
	}
	switch e.ActorType {
	case ActorAccount, ActorPlatformAdmin, ActorServiceClient, ActorSystem:
	default:
		errs = append(errs, fmt.Errorf("unknown actor type %q", e.ActorType))
	}
	switch e.Result {
	case Success, Failure:
	default:
		errs = append(errs, fmt.Errorf("unknown result %q", e.Result))
	}
	if e.ActorType == ActorPlatformAdmin && e.Reason == "" {
		errs = append(errs, errors.New("platform admin actions need a reason"))
	}
	return errors.Join(errs...)
}

// AppendBy is Append with the actor fields of e taken from by.
func AppendBy(ctx context.Context, tx pgx.Tx, by Actor, e Event) (Recorded, error) {
	e.ActorType, e.ActorID, e.Reason, e.IP, e.UserAgent = by.Type, by.ID, by.Reason, by.IP, by.UserAgent
	return Append(ctx, tx, e)
}

// Append writes e to its chain inside tx, the caller's transaction, so the
// audit record commits or rolls back with the change it describes. Appends to
// one chain are serialised; different chains do not block each other.
//
// A failure event (a failed login, a refused action) must outlive the failed
// operation: record it in its own transaction, not in the one being rolled
// back.
func Append(ctx context.Context, tx pgx.Tx, e Event) (Recorded, error) {
	if err := e.validate(); err != nil {
		return Recorded{}, fmt.Errorf("audit: %w", err)
	}
	details, err := canonicalDetails(e.Details)
	if err != nil {
		return Recorded{}, fmt.Errorf("audit: details: %w", err)
	}

	q := dbgen.New(tx)
	chain := e.ChainKey()
	if err := q.LockAuditChain(ctx, dbgen.LockAuditChainParams{Namespace: db.LockNamespaceAudit, ChainKey: chain}); err != nil {
		return Recorded{}, fmt.Errorf("audit: lock chain: %w", err)
	}
	seq, prev := int64(1), genesis
	head, err := q.GetAuditChainHead(ctx, chain)
	switch {
	case err == nil:
		seq, prev = head.Seq+1, head.Hash
	case !errors.Is(err, pgx.ErrNoRows):
		return Recorded{}, fmt.Errorf("audit: read chain head: %w", err)
	}

	row := dbgen.InsertAuditEventParams{
		ID:               uuid.Must(uuid.NewV7()),
		OccurredAt:       pgtype.Timestamptz{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true},
		ChainKey:         chain,
		Seq:              seq,
		TenantID:         nullUUID(e.TenantID),
		ActorType:        string(e.ActorType),
		ActorID:          nullUUID(e.ActorID),
		Action:           e.Action,
		TargetType:       text(e.TargetType),
		TargetID:         nullUUID(e.TargetID),
		SubjectAccountID: nullUUID(e.SubjectAccountID),
		Result:           string(e.Result),
		Reason:           text(e.Reason),
		Ip:               normaliseIP(e.IP),
		UserAgent:        text(sanitiseUserAgent(e.UserAgent)),
		Details:          details,
		PrevHash:         prev,
	}
	hashed := fromInsert(row)
	from, err := newCommitted(hashed.origin())
	if err != nil {
		return Recorded{}, fmt.Errorf("audit: hash: %w", err)
	}
	reason, err := newCommitted(hashed.Reason != nil, hashed.Reason)
	if err != nil {
		return Recorded{}, fmt.Errorf("audit: hash: %w", err)
	}
	row.HashVersion = hashCommitted
	row.OriginSalt, row.OriginHash, row.ReasonSalt, row.ReasonHash = from.salt, from.hash, reason.salt, reason.hash
	row.Hash, err = hashCommittedRow(prev, hashed, from.hash, reason.hash)
	if err != nil {
		return Recorded{}, fmt.Errorf("audit: hash: %w", err)
	}
	if err := q.InsertAuditEvent(ctx, row); err != nil {
		return Recorded{}, fmt.Errorf("audit: insert: %w", err)
	}
	return Recorded{ID: row.ID, ChainKey: chain, Seq: seq, Hash: row.Hash}, nil
}

// ErrChainBroken reports a chain that fails verification.
var ErrChainBroken = errors.New("audit: chain broken")

// Report is the result of verifying one chain.
type Report struct {
	ChainKey string
	Events   int64
}

// Limitation: removing the newest events of a chain leaves a shorter valid
// chain (it needs signed chain-head checkpoints).

// verifyPageSize bounds memory while walking a chain.
const verifyPageSize = 500

// Verify walks a chain in sequence order inside tx and checks that sequence
// numbers are contiguous from 1, or from the checkpoint that retention left
// (DropOld), each prev_hash equals the previous hash and each hash matches its
// row. Scrubbed personal data (ScrubAccount) is no failure. The first failure is returned as ErrChainBroken
// with the sequence number. A scheduled worker job will run it
// (docs/11-operations.md §6: "audit chain verification failure" alert).
func Verify(ctx context.Context, tx pgx.Tx, chainKey string) (Report, error) {
	q := dbgen.New(tx)
	report := Report{ChainKey: chainKey}
	prev, after := genesis, int64(0)
	switch from, err := q.GetAuditCheckpoint(ctx, chainKey); {
	case err == nil:
		prev, after = from.Hash, from.Seq
	case !errors.Is(err, pgx.ErrNoRows):
		return report, fmt.Errorf("audit: read checkpoint: %w", err)
	}
	legacyEnd, err := q.GetLegacyChainEnd(ctx, chainKey)
	if err != nil {
		return report, fmt.Errorf("audit: read legacy chain end: %w", err)
	}
	for {
		rows, err := q.ListAuditChain(ctx, dbgen.ListAuditChainParams{ChainKey: chainKey, AfterSeq: after, PageSize: verifyPageSize})
		if err != nil {
			return report, fmt.Errorf("audit: read chain: %w", err)
		}
		for _, r := range rows {
			want := after + 1
			switch {
			case r.Seq != want:
				return report, fmt.Errorf("%w: %s at seq %d: expected seq %d", ErrChainBroken, chainKey, r.Seq, want)
			case !bytes.Equal(r.PrevHash, prev):
				return report, fmt.Errorf("%w: %s at seq %d: prev_hash does not match the previous event", ErrChainBroken, chainKey, r.Seq)
			case r.HashVersion != hashCommitted && r.Seq > legacyEnd:
				// Else calling an event old would be a way around its hash.
				return report, fmt.Errorf("%w: %s at seq %d: hash version %d is only for older events", ErrChainBroken, chainKey, r.Seq, r.HashVersion)
			}
			if err := verifyRow(prev, r); err != nil {
				return report, fmt.Errorf("%w: %s at seq %d: %w", ErrChainBroken, chainKey, r.Seq, err)
			}
			prev, after = r.Hash, r.Seq
			report.Events++
		}
		if len(rows) < verifyPageSize {
			return report, nil
		}
	}
}

func nullUUID(id *uuid.UUID) uuid.NullUUID {
	if id == nil {
		return uuid.NullUUID{}
	}
	return uuid.NullUUID{UUID: *id, Valid: true}
}

func text(s string) pgtype.Text { return pgtype.Text{String: s, Valid: s != ""} }

// maxUserAgent bounds the stored User-Agent.
const maxUserAgent = 512

// sanitiseUserAgent makes a client-supplied User-Agent safe to store: valid
// UTF-8, no NUL bytes (PostgreSQL rejects them, which would roll back the
// caller's transaction), and bounded length.
func sanitiseUserAgent(ua string) string {
	ua = strings.ReplaceAll(strings.ToValidUTF8(ua, "\uFFFD"), "\x00", "")
	if len(ua) > maxUserAgent {
		ua = strings.ToValidUTF8(ua[:maxUserAgent], "")
	}
	return ua
}

// normaliseIP stores addresses in one form: IPv4-mapped IPv6 as IPv4, and no
// zone (inet cannot store it, so it would change the hash on read).
func normaliseIP(a *netip.Addr) *netip.Addr {
	if a == nil || !a.IsValid() {
		return nil
	}
	n := a.Unmap().WithZone("")
	return &n
}

// LockPlatformChain makes the transaction wait its turn on the platform
// chain now, as appending to it would. It is for a transaction whose
// duration, or what it blocks, must not tell whether it appends there.
func LockPlatformChain(ctx context.Context, tx pgx.Tx) error {
	if err := dbgen.New(tx).LockAuditChain(ctx, dbgen.LockAuditChainParams{Namespace: db.LockNamespaceAudit, ChainKey: PlatformChain}); err != nil {
		return fmt.Errorf("audit: lock chain: %w", err)
	}
	return nil
}
