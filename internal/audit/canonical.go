package audit

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// canonicalRow is the hashed form of an event: fixed field order, UTC
// timestamps with microsecond precision (PostgreSQL's), and canonical details
// JSON, so a row read back from the database hashes exactly as it did when
// written.
type canonicalRow struct {
	ID               string          `json:"id"`
	OccurredAt       string          `json:"occurred_at"`
	ChainKey         string          `json:"chain_key"`
	Seq              int64           `json:"seq"`
	TenantID         *string         `json:"tenant_id"`
	ActorType        string          `json:"actor_type"`
	ActorID          *string         `json:"actor_id"`
	Action           string          `json:"action"`
	TargetType       *string         `json:"target_type"`
	TargetID         *string         `json:"target_id"`
	SubjectAccountID *string         `json:"subject_account_id"`
	Result           string          `json:"result"`
	Reason           *string         `json:"reason"`
	IP               *string         `json:"ip"`
	UserAgent        *string         `json:"user_agent"`
	Details          json.RawMessage `json:"details"`
}

// The values of audit_events.hash_version.
const (
	hashScrubbed  = 0 // a hashPlain row whose personal data was scrubbed: its hash can no longer be checked
	hashPlain     = 1 // the hash covers the personal data itself
	hashCommitted = 2 // the hash covers a salted hash of each part of it
)

// committedRow is what the hash of a hashCommitted row covers: the event
// with OriginHash and ReasonHash in place of the data they stand for, so
// scrubbing that data leaves the hash as it was.
type committedRow struct {
	Version int `json:"v"`
	canonicalRow
	OriginHash []byte `json:"origin_hash"`
	ReasonHash []byte `json:"reason_hash"`
}

// origin is where an event's request came from.
type origin struct {
	IP        *string `json:"ip"`
	UserAgent *string `json:"user_agent"`
}

// commit returns sha256(salt || JSON of data).
func commit(salt []byte, data any) ([]byte, error) {
	b, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(salt)
	h.Write(b)
	return h.Sum(nil), nil
}

// committed is one part of an event's personal data with its salted hash.
// All nil: the event has no such data. Only the hash: it was scrubbed.
type committed struct{ salt, hash []byte }

func newCommitted(present bool, data any) (committed, error) {
	if !present {
		return committed{}, nil
	}
	c := committed{salt: make([]byte, sha256.Size)}
	_, _ = rand.Read(c.salt) // crypto/rand.Read never fails (Go 1.24+)
	var err error
	c.hash, err = commit(c.salt, data)
	return c, err
}

// check reports whether the stored data is what was committed to.
func (c committed) check(present bool, data any) (bool, error) {
	if c.salt == nil {
		return !present, nil // there was none, or it was scrubbed
	}
	sum, err := commit(c.salt, data)
	return err == nil && present && bytes.Equal(sum, c.hash), err
}

func (r canonicalRow) origin() (present bool, data origin) {
	return r.IP != nil || r.UserAgent != nil, origin{IP: r.IP, UserAgent: r.UserAgent}
}

// hashCommittedRow is hashRow for a hashCommitted row.
func hashCommittedRow(prev []byte, row canonicalRow, originHash, reasonHash []byte) ([]byte, error) {
	details, err := canonicalJSON(row.Details)
	if err != nil {
		return nil, err
	}
	row.Details, row.IP, row.UserAgent, row.Reason = details, nil, nil, nil
	return chainHash(prev, committedRow{Version: hashCommitted, canonicalRow: row, OriginHash: originHash, ReasonHash: reasonHash})
}

// hashRow computes sha256(prev || canonical JSON of the row).
func hashRow(prev []byte, row canonicalRow) ([]byte, error) {
	details, err := canonicalJSON(row.Details)
	if err != nil {
		return nil, err
	}
	row.Details = details
	return chainHash(prev, row)
}

func chainHash(prev []byte, row any) ([]byte, error) {
	b, err := json.Marshal(row)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(prev)
	h.Write(b)
	return h.Sum(nil), nil
}

func fromInsert(r dbgen.InsertAuditEventParams) canonicalRow {
	return canonicalRow{
		ID: r.ID.String(), OccurredAt: canonicalTime(r.OccurredAt), ChainKey: r.ChainKey, Seq: r.Seq,
		TenantID: optUUID(r.TenantID), ActorType: r.ActorType, ActorID: optUUID(r.ActorID), Action: r.Action,
		TargetType: optText(r.TargetType), TargetID: optUUID(r.TargetID), SubjectAccountID: optUUID(r.SubjectAccountID),
		Result: r.Result, Reason: optText(r.Reason), IP: optIP(r.Ip), UserAgent: optText(r.UserAgent), Details: r.Details,
	}
}

func fromStored(r dbgen.AuditEvent) canonicalRow {
	return canonicalRow{
		ID: r.ID.String(), OccurredAt: canonicalTime(r.OccurredAt), ChainKey: r.ChainKey, Seq: r.Seq,
		TenantID: optUUID(r.TenantID), ActorType: r.ActorType, ActorID: optUUID(r.ActorID), Action: r.Action,
		TargetType: optText(r.TargetType), TargetID: optUUID(r.TargetID), SubjectAccountID: optUUID(r.SubjectAccountID),
		Result: r.Result, Reason: optText(r.Reason), IP: optIP(r.Ip), UserAgent: optText(r.UserAgent), Details: r.Details,
	}
}

// verifyRow checks a stored event against its hash and the hash of the event
// before it. A hashScrubbed one only holds its place in the chain.
func verifyRow(prev []byte, r dbgen.AuditEvent) error {
	row := fromStored(r)
	var sum []byte
	var err error
	switch r.HashVersion {
	case hashScrubbed:
		return nil
	case hashPlain:
		sum, err = hashRow(prev, row)
	case hashCommitted:
		hasOrigin, from := row.origin()
		var ok bool
		if ok, err = (committed{r.OriginSalt, r.OriginHash}).check(hasOrigin, from); err == nil && !ok {
			return errors.New("ip or user_agent does not match its hash")
		}
		if err == nil {
			if ok, err = (committed{r.ReasonSalt, r.ReasonHash}).check(row.Reason != nil, row.Reason); err == nil && !ok {
				return errors.New("reason does not match its hash")
			}
		}
		if err == nil {
			sum, err = hashCommittedRow(prev, row, r.OriginHash, r.ReasonHash)
		}
	default:
		return fmt.Errorf("unknown hash version %d", r.HashVersion)
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(sum, r.Hash) {
		return errors.New("content does not match its hash")
	}
	return nil
}

func canonicalTime(t pgtype.Timestamptz) string {
	return t.Time.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")
}

func optUUID(u uuid.NullUUID) *string {
	if !u.Valid {
		return nil
	}
	s := u.UUID.String()
	return &s
}

func optText(t pgtype.Text) *string {
	if !t.Valid {
		return nil
	}
	return &t.String
}

func optIP(a *netip.Addr) *string {
	if a == nil || !a.IsValid() {
		return nil
	}
	s := a.Unmap().WithZone("").String()
	return &s
}

// canonicalDetails encodes details as canonical JSON ({} when empty).
func canonicalDetails(details map[string]any) ([]byte, error) {
	if len(details) == 0 {
		return []byte("{}"), nil
	}
	b, err := json.Marshal(details)
	if err != nil {
		return nil, err
	}
	return canonicalJSON(b)
}

// canonicalJSON re-encodes JSON with sorted object keys and numbers in plain
// decimal form, so values survive a round trip through jsonb (which reorders
// keys and may rewrite numbers such as 1e2 as 100) with identical bytes.
func canonicalJSON(raw []byte) ([]byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return []byte("{}"), nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	v, err := normaliseNumbers(v)
	if err != nil {
		return nil, err
	}
	return json.Marshal(v) // maps marshal with sorted keys
}

func normaliseNumbers(v any) (any, error) {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			n, err := normaliseNumbers(val)
			if err != nil {
				return nil, err
			}
			t[k] = n
		}
		return t, nil
	case []any:
		for i, val := range t {
			n, err := normaliseNumbers(val)
			if err != nil {
				return nil, err
			}
			t[i] = n
		}
		return t, nil
	case json.Number:
		f, ok := new(big.Float).SetPrec(256).SetString(t.String())
		if !ok {
			return nil, fmt.Errorf("invalid number %q", t)
		}
		return json.Number(f.Text('f', -1)), nil
	default:
		return v, nil
	}
}
