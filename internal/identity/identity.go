package identity

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// Errors returned by the repository functions.
var (
	ErrIdentifierTaken = errors.New("identity: identifier already belongs to an account")
	ErrNotFound        = errors.New("identity: not found")
	ErrNotActive       = errors.New("identity: account is not active")
	ErrNotVerified     = errors.New("identity: identifier is not verified")
)

// Status is an Account status (docs/05 §2.1).
type Status = dbgen.AccountStatus

// The Account statuses.
const (
	StatusPending         = dbgen.AccountStatusPending
	StatusActive          = dbgen.AccountStatusActive
	StatusDisabled        = dbgen.AccountStatusDisabled
	StatusPendingDeletion = dbgen.AccountStatusPendingDeletion
)

// Kind is an Identifier kind.
type Kind = dbgen.IdentifierKind

// The Identifier kinds.
const (
	KindEmail    = dbgen.IdentifierKindEmail
	KindPhone    = dbgen.IdentifierKindPhone
	KindUsername = dbgen.IdentifierKindUsername // no message can go to it
)

// Account is one person's global identity, shared across Tenants (ADR 0002).
type Account struct {
	ID          uuid.UUID
	Status      Status
	DisplayName string
	GivenName   string
	FamilyName  string
	PictureURL  string
	Locale      string
	Version     int64 // of the Global Profile
	CreatedAt   time.Time
	UpdatedAt   time.Time
	// For Platform Admins.
	DisabledReason string
	LastLoginAt    time.Time // zero: never
}

// Identifier is a globally unique handle of an Account.
type Identifier struct {
	ID         uuid.UUID
	AccountID  uuid.UUID
	Kind       Kind
	Value      string // normalised
	VerifiedAt *time.Time
	Primary    bool
}

// Verified reports whether the Identifier has been verified.
func (i Identifier) Verified() bool { return i.VerifiedAt != nil }

// NewAccount describes an Account to create.
type NewAccount struct {
	Email       string // required unless Phone is set; normalised by CreateAccount
	Phone       string // in international form; used when Email is empty
	DisplayName string
	GivenName   string
	FamilyName  string
	PictureURL  string
	Locale      string // default "en"
	Status      Status // default pending
}

// CreateAccount creates an Account with its email or phone as the primary
// (not yet verified) Identifier, and writes the account.created audit
// event, all in tx. It returns ErrIdentifierTaken if another Account has it.
func CreateAccount(ctx context.Context, tx pgx.Tx, in NewAccount, by audit.Actor) (Account, Identifier, error) {
	kind, value, err := KindEmail, "", error(nil)
	if in.Email == "" && in.Phone != "" {
		kind = KindPhone
		value, err = NormalizePhone(in.Phone, "")
	} else {
		value, err = NormalizeEmail(in.Email)
	}
	if err != nil {
		return Account{}, Identifier{}, err
	}
	if in.Locale == "" {
		in.Locale = "en"
	}
	if in.Status == "" {
		in.Status = StatusPending
	}
	q := dbgen.New(tx)
	row, err := q.InsertAccount(ctx, dbgen.InsertAccountParams{
		ID: newID(), Status: in.Status, Locale: in.Locale,
		DisplayName: text(in.DisplayName), GivenName: text(in.GivenName), FamilyName: text(in.FamilyName),
		PictureUrl: text(in.PictureURL),
	})
	if err != nil {
		return Account{}, Identifier{}, fmt.Errorf("identity: insert account: %w", err)
	}
	acc := toAccount(row)
	ident, err := insertIdentifier(ctx, q, acc.ID, kind, value, true)
	if err != nil {
		return Account{}, Identifier{}, err
	}
	if err := record(ctx, tx, by, "account.created", "account", acc.ID, acc.ID,
		map[string]any{"status": string(acc.Status), "identifier_kind": string(kind)}); err != nil {
		return Account{}, Identifier{}, err
	}
	// The state change, its audit event and its outbox event commit together
	// (docs/02 §3). The payload carries IDs only, no personal data.
	if _, err := events.Publish(ctx, tx, events.Event{Type: "account.created", Payload: accountCreated{
		AccountID: acc.ID, Status: string(acc.Status),
	}}); err != nil {
		return Account{}, Identifier{}, fmt.Errorf("identity: %w", err)
	}
	return acc, ident, nil
}

// accountCreated is the account.created event payload.
type accountCreated struct {
	AccountID uuid.UUID `json:"account_id"`
	Status    string    `json:"status"`
}

// GetAccount returns an Account by ID.
func GetAccount(ctx context.Context, tx pgx.Tx, id uuid.UUID) (Account, error) {
	row, err := dbgen.New(tx).GetAccount(ctx, id)
	if err != nil {
		return Account{}, dbErr("get account", err)
	}
	return toAccount(row), nil
}

// RecordLogin notes that the Account signs in now, or returns ErrNotActive if
// it is not active. Until tx ends its status cannot change, so an IAM Session
// that tx creates is there for DisableAccount to end. Call it before locking
// a Credential.
func RecordLogin(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	n, err := dbgen.New(tx).RecordLogin(ctx, id)
	if err != nil {
		return fmt.Errorf("identity: record login: %w", err)
	}
	if n == 0 {
		return ErrNotActive
	}
	return nil
}

// AddEmail adds an unverified, non-primary email Identifier to an Account and
// writes the identifier.added audit event.
func AddEmail(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, rawEmail string, by audit.Actor) (Identifier, error) {
	email, err := NormalizeEmail(rawEmail)
	if err != nil {
		return Identifier{}, err
	}
	return add(ctx, tx, accountID, KindEmail, email, by)
}

func add(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, kind Kind, value string, by audit.Actor) (Identifier, error) {
	ident, err := insertIdentifier(ctx, dbgen.New(tx), accountID, kind, value, false)
	if err != nil {
		return Identifier{}, err
	}
	if err := record(ctx, tx, by, "identifier.added", "identifier", ident.ID, accountID,
		map[string]any{"identifier_kind": string(kind)}); err != nil {
		return Identifier{}, err
	}
	return ident, nil
}

// AddVerified records that the Account proved control of a normalised
// email address or phone number: it is added if the Account does not have
// it, marked verified, and becomes the primary one if the Account has no
// verified primary of its kind. ErrIdentifierTaken: another Account has it.
func AddVerified(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, kind Kind, value string, by audit.Actor) (Identifier, error) {
	ident, err := Lookup(ctx, tx, kind, value)
	switch {
	case errors.Is(err, ErrNotFound):
		ident, err = add(ctx, tx, accountID, kind, value, by)
	case err == nil && ident.AccountID != accountID:
		err = ErrIdentifierTaken
	}
	if err != nil {
		return Identifier{}, err
	}
	if ident, err = MarkVerified(ctx, tx, ident.ID, by); err != nil {
		return Identifier{}, err
	}
	all, err := ListIdentifiers(ctx, tx, accountID)
	if err != nil {
		return Identifier{}, err
	}
	if slices.ContainsFunc(all, func(i Identifier) bool { return i.Kind == kind && i.Primary && i.Verified() }) {
		return ident, nil
	}
	if err := SetPrimary(ctx, tx, accountID, ident, by); err != nil {
		return Identifier{}, err
	}
	ident.Primary = true
	return ident, nil
}

// Lookup finds the Identifier with this normalised value, or ErrNotFound.
func Lookup(ctx context.Context, tx pgx.Tx, kind Kind, value string) (Identifier, error) {
	row, err := dbgen.New(tx).GetIdentifierByValue(ctx, dbgen.GetIdentifierByValueParams{Kind: kind, ValueNorm: value})
	if err != nil {
		return Identifier{}, dbErr("lookup identifier", err)
	}
	return toIdentifier(row), nil
}

// Preferred returns the Account's Identifier of a kind that messages go to
// and pages show: the verified ones first, among them the primary.
func Preferred(idents []Identifier, kind Kind) (Identifier, bool) {
	var best Identifier
	rank := -1
	for _, i := range idents {
		r := 0
		if i.Verified() {
			r += 2
		}
		if i.Primary {
			r++
		}
		if i.Kind == kind && r > rank {
			best, rank = i, r
		}
	}
	return best, rank >= 0
}

// LookupEmail finds the email Identifier with this address (any spelling).
// It returns ErrNotFound for unknown and invalid addresses alike.
func LookupEmail(ctx context.Context, tx pgx.Tx, rawEmail string) (Identifier, error) {
	email, err := NormalizeEmail(rawEmail)
	if err != nil {
		return Identifier{}, ErrNotFound
	}
	return Lookup(ctx, tx, KindEmail, email)
}

// ListIdentifiers returns an Account's Identifiers.
func ListIdentifiers(ctx context.Context, tx pgx.Tx, accountID uuid.UUID) ([]Identifier, error) {
	rows, err := dbgen.New(tx).ListAccountIdentifiers(ctx, accountID)
	if err != nil {
		return nil, fmt.Errorf("identity: list identifiers: %w", err)
	}
	out := make([]Identifier, len(rows))
	for i, r := range rows {
		out[i] = toIdentifier(r)
	}
	return out, nil
}

// MarkVerified records that the owner of the Identifier with this ID proved
// control of it and writes the identifier.verified audit event. Verifying
// twice (even concurrently, or from a stale copy) keeps the first time and
// writes no second event.
func MarkVerified(ctx context.Context, tx pgx.Tx, identifierID uuid.UUID, by audit.Actor) (Identifier, error) {
	q := dbgen.New(tx)
	row, err := q.MarkIdentifierVerified(ctx, identifierID)
	if errors.Is(err, pgx.ErrNoRows) {
		// Already verified, or gone.
		row, err = q.GetIdentifier(ctx, identifierID)
		if err != nil {
			return Identifier{}, dbErr("get identifier", err)
		}
		return toIdentifier(row), nil
	}
	if err != nil {
		return Identifier{}, dbErr("mark verified", err)
	}
	if err := record(ctx, tx, by, "identifier.verified", "identifier", row.ID, row.AccountID,
		map[string]any{"identifier_kind": string(row.Kind)}); err != nil {
		return Identifier{}, err
	}
	return toIdentifier(row), nil
}

// SetPrimary makes a verified Identifier the Account's primary one of its
// kind and writes the identifier.primary_changed audit event. It returns
// ErrNotVerified for an unverified Identifier and ErrNotFound if the
// Identifier is not the Account's.
func SetPrimary(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, ident Identifier, by audit.Actor) error {
	if ident.AccountID != accountID {
		return ErrNotFound
	}
	if !ident.Verified() {
		return ErrNotVerified
	}
	if ident.Primary {
		return nil
	}
	q := dbgen.New(tx)
	if err := q.ClearPrimaryIdentifier(ctx, dbgen.ClearPrimaryIdentifierParams{AccountID: accountID, Kind: ident.Kind}); err != nil {
		return fmt.Errorf("identity: clear primary: %w", err)
	}
	n, err := q.SetPrimaryIdentifier(ctx, dbgen.SetPrimaryIdentifierParams{ID: ident.ID, AccountID: accountID})
	if err != nil {
		return fmt.Errorf("identity: set primary: %w", err)
	}
	if n != 1 {
		// Deleted or unverified since it was read: the caller's tx rolls
		// back, restoring the old primary.
		return ErrNotFound
	}
	return record(ctx, tx, by, "identifier.primary_changed", "identifier", ident.ID, accountID,
		map[string]any{"identifier_kind": string(ident.Kind)})
}

func insertIdentifier(ctx context.Context, q *dbgen.Queries, accountID uuid.UUID, kind Kind, value string, primary bool) (Identifier, error) {
	row, err := q.InsertIdentifier(ctx, dbgen.InsertIdentifierParams{
		ID: newID(), AccountID: accountID, Kind: kind, ValueNorm: value, IsPrimary: primary,
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "account_identifiers_value_unique" {
		return Identifier{}, ErrIdentifierTaken
	}
	if err != nil {
		return Identifier{}, fmt.Errorf("identity: insert identifier: %w", err)
	}
	return toIdentifier(row), nil
}

// record appends the audit event for a change to an Account. Identifier
// values are personal data and never go into the audit details.
func record(ctx context.Context, tx pgx.Tx, by audit.Actor, action, targetType string, targetID, accountID uuid.UUID, details map[string]any) error {
	_, err := audit.AppendBy(ctx, tx, by, audit.Event{
		Action: action, TargetType: targetType, TargetID: &targetID, SubjectAccountID: &accountID,
		Result: audit.Success, Details: details,
	})
	if err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	return nil
}

// dbErr maps "no rows" to ErrNotFound and wraps anything else.
func dbErr(op string, err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return fmt.Errorf("identity: %s: %w", op, err)
}

func text(s string) pgtype.Text { return pgtype.Text{String: s, Valid: s != ""} }

func newID() uuid.UUID { return uuid.Must(uuid.NewV7()) }

func toAccount(r dbgen.Account) Account {
	return Account{
		ID: r.ID, Status: r.Status, DisplayName: r.DisplayName.String, GivenName: r.GivenName.String,
		FamilyName: r.FamilyName.String, PictureURL: r.PictureUrl.String, Locale: r.Locale,
		Version: r.Version, CreatedAt: r.CreatedAt.Time, UpdatedAt: r.UpdatedAt.Time,
		DisabledReason: r.DisabledReason.String, LastLoginAt: r.LastLoginAt.Time,
	}
}

func toIdentifier(r dbgen.AccountIdentifier) Identifier {
	i := Identifier{ID: r.ID, AccountID: r.AccountID, Kind: r.Kind, Value: r.ValueNorm, Primary: r.IsPrimary}
	if r.VerifiedAt.Valid {
		t := r.VerifiedAt.Time
		i.VerifiedAt = &t
	}
	return i
}
