package mfa

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/token"
)

// ErrPasskey covers every passkey answer that is refused: an unknown
// passkey, a bad signature, the wrong origin or rp.id, a missing user
// verification, or a ceremony that expired or was used.
var ErrPasskey = errors.New("mfa: passkey refused")

// ActionSignCount flags a passkey whose signature counter did not grow: it
// may have been copied (docs/08 §2). The login goes on.
const ActionSignCount = "mfa.passkey_sign_count_regression"

// Ceremony is what a passkey is asked for. An answer counts only for the
// Ceremony it was begun for.
type Ceremony string

// The ceremonies.
const (
	// CeremonyLogin signs in, in place of Identifier and password: the user
	// is verified by the authenticator (PIN, fingerprint, face).
	CeremonyLogin Ceremony = "login"
	// CeremonyReauthenticate repeats the primary authentication (Step-up
	// rule 1), so it verifies the user too.
	CeremonyReauthenticate Ceremony = "reauthenticate"
	// CeremonyFactor proves possession beside another authentication.
	CeremonyFactor Ceremony = "factor"
	// CeremonyEnroll registers a new passkey.
	CeremonyEnroll Ceremony = "enroll"
)

// PasskeyConfig is the WebAuthn relying party.
type PasskeyConfig struct {
	RPID   string // the IAM's host: passkeys work there only
	Origin string // the only origin accepted, scheme://host[:port]
	Name   string // shown by some browsers
}

// Passkeys registers and verifies passkeys (WebAuthn, docs/04 F13).
type Passkeys struct {
	pool *db.Pool
	rdb  *redis.Client
	wa   *webauthn.WebAuthn
}

// NewPasskeys returns the service. RPID must be a domain name.
func NewPasskeys(pool *db.Pool, rdb *redis.Client, cfg PasskeyConfig) (*Passkeys, error) {
	wa, err := webauthn.New(&webauthn.Config{
		RPID: cfg.RPID, RPDisplayName: cfg.Name, RPOrigins: []string{cfg.Origin},
		// Who made the authenticator is not asked: nothing decides on it.
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred, // so it can sign in without an Identifier
			UserVerification: protocol.VerificationPreferred,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("mfa: passkeys: %w", err)
	}
	return &Passkeys{pool: pool, rdb: rdb, wa: wa}, nil
}

// Options start a ceremony in the browser.
type Options struct {
	// ID names the ceremony; it comes back with the answer.
	ID string `json:"ceremony"`
	// PublicKey is the argument of navigator.credentials.get or create, in
	// its JSON form (binary values in base64url).
	PublicKey any `json:"publicKey"`
}

// Answer is a ceremony's result, as posted by the browser.
type Answer struct {
	// Request is the sign-in request: the one the ceremony was begun for.
	Request string
	ID      string // Options.ID
	JSON    []byte // the PublicKeyCredential, in its JSON form
}

// Passkey is one that was verified.
type Passkey struct {
	ID        uuid.UUID
	AccountID uuid.UUID
	Method    string // its amr value: token.AMRHardwareKey or AMRSoftwareKey
}

// begun is a ceremony waiting in Redis for its answer.
type begun struct {
	Kind      Ceremony             `json:"kind"`
	Request   string               `json:"request"`
	AccountID uuid.UUID            `json:"account_id"` // nil for a login
	Data      webauthn.SessionData `json:"data"`
}

// BeginLogin starts a sign-in with whichever passkey the user picks. The
// options are the same for everyone and name no Account.
func (p *Passkeys) BeginLogin(ctx context.Context, request string) (Options, error) {
	o, data, err := p.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return Options{}, fmt.Errorf("mfa: begin passkey login: %w", err)
	}
	return p.begin(ctx, begun{Kind: CeremonyLogin, Request: request, Data: *data}, o.Response)
}

// BeginVerify asks for one of the Account's passkeys.
func (p *Passkeys) BeginVerify(ctx context.Context, kind Ceremony, accountID uuid.UUID, request string) (Options, error) {
	u, err := p.user(ctx, accountID, "")
	if err != nil {
		return Options{}, err
	}
	if len(u.passkeys) == 0 {
		return Options{}, ErrNotFound
	}
	verification := protocol.VerificationPreferred
	if kind != CeremonyFactor {
		verification = protocol.VerificationRequired
	}
	o, data, err := p.wa.BeginLogin(u, webauthn.WithUserVerification(verification))
	if err != nil {
		return Options{}, fmt.Errorf("mfa: begin passkey: %w", err)
	}
	return p.begin(ctx, begun{Kind: kind, Request: request, AccountID: accountID, Data: *data}, o.Response)
}

// BeginEnroll starts the registration of a new passkey, on an authenticator
// that holds none of the Account's yet. name labels it there (e.g. the
// email).
func (p *Passkeys) BeginEnroll(ctx context.Context, accountID uuid.UUID, name, request string) (Options, error) {
	return p.beginEnroll(ctx, accountID, name, request, protocol.VerificationPreferred)
}

// BeginEnrollVerified is BeginEnroll for a passkey that must be able to sign
// in alone: the authenticator has to ask for a PIN, fingerprint or face.
func (p *Passkeys) BeginEnrollVerified(ctx context.Context, accountID uuid.UUID, name, request string) (Options, error) {
	return p.beginEnroll(ctx, accountID, name, request, protocol.VerificationRequired)
}

func (p *Passkeys) beginEnroll(ctx context.Context, accountID uuid.UUID, name, request string, verification protocol.UserVerificationRequirement) (Options, error) {
	u, err := p.user(ctx, accountID, name)
	if err != nil {
		return Options{}, err
	}
	selection := p.wa.Config.AuthenticatorSelection
	selection.UserVerification = verification
	o, data, err := p.wa.BeginRegistration(u, webauthn.WithAuthenticatorSelection(selection),
		webauthn.WithExclusions(webauthn.Credentials(u.WebAuthnCredentials()).CredentialDescriptors()))
	if err != nil {
		return Options{}, fmt.Errorf("mfa: begin passkey enrollment: %w", err)
	}
	return p.begin(ctx, begun{Kind: CeremonyEnroll, Request: request, AccountID: accountID, Data: *data}, o.Response)
}

func (p *Passkeys) begin(ctx context.Context, c begun, publicKey any) (Options, error) {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw) // never fails (Go 1.24+)
	id := base64.RawURLEncoding.EncodeToString(raw)
	b, err := json.Marshal(c)
	if err != nil {
		return Options{}, fmt.Errorf("mfa: passkey ceremony: %w", err)
	}
	if err := p.rdb.Set(ctx, redis.WebAuthnKey(id), b, redis.WebAuthnTTL).Err(); err != nil {
		return Options{}, fmt.Errorf("mfa: store passkey ceremony: %w", err)
	}
	return Options{ID: id, PublicKey: publicKey}, nil
}

// take uses up the ceremony an answer is for: a challenge is answered once.
func (p *Passkeys) take(ctx context.Context, kind Ceremony, accountID uuid.UUID, a Answer) (webauthn.SessionData, error) {
	b, err := p.rdb.GetDel(ctx, redis.WebAuthnKey(a.ID)).Bytes()
	if redis.IsNil(err) {
		return webauthn.SessionData{}, fmt.Errorf("%w: ceremony expired or used", ErrPasskey)
	}
	if err != nil {
		return webauthn.SessionData{}, fmt.Errorf("mfa: read passkey ceremony: %w", err)
	}
	var c begun
	if err := json.Unmarshal(b, &c); err != nil {
		return webauthn.SessionData{}, fmt.Errorf("mfa: passkey ceremony: %w", err)
	}
	if c.Kind != kind || c.Request != a.Request || c.AccountID != accountID {
		return webauthn.SessionData{}, fmt.Errorf("%w: ceremony of another step", ErrPasskey)
	}
	return c.Data, nil
}

// Login verifies the answer to BeginLogin: the passkey tells the Account,
// which must be active. ErrPasskey otherwise; the caller audits the failed
// login, as for a password, with Passkey.AccountID if the passkey is known.
func (p *Passkeys) Login(ctx context.Context, a Answer, by audit.Actor) (Passkey, error) {
	return p.verify(ctx, CeremonyLogin, uuid.Nil, a, by)
}

// Verify checks the answer to BeginVerify, audited as mfa.verified. On
// success the caller records Passkey.Method with session.Store.AddFactor.
func (p *Passkeys) Verify(ctx context.Context, kind Ceremony, accountID uuid.UUID, a Answer, by audit.Actor) (Passkey, error) {
	out, err := p.verify(ctx, kind, accountID, a, by)
	if errors.Is(err, ErrPasskey) {
		if rerr := p.refused(ctx, by, accountID, ActionVerified); rerr != nil {
			return Passkey{}, rerr
		}
	}
	return out, err
}

func (p *Passkeys) verify(ctx context.Context, kind Ceremony, accountID uuid.UUID, a Answer, by audit.Actor) (Passkey, error) {
	data, err := p.take(ctx, kind, accountID, a)
	if err != nil {
		return Passkey{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(a.JSON)
	if err != nil {
		return Passkey{}, refusal(err)
	}
	var out Passkey
	var known uuid.UUID
	err = p.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		row, err := q.LockPasskey(ctx, parsed.RawID)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: unknown passkey", ErrPasskey)
		}
		if err != nil {
			return fmt.Errorf("mfa: get passkey: %w", err)
		}
		known = row.AccountID
		acc, err := q.GetAccount(ctx, row.AccountID)
		if err != nil {
			return fmt.Errorf("mfa: get account: %w", err)
		}
		if acc.Status != dbgen.AccountStatusActive || (accountID != uuid.Nil && row.AccountID != accountID) {
			return fmt.Errorf("%w: not this account's, or not active", ErrPasskey)
		}
		all, err := q.ListPasskeys(ctx, row.AccountID)
		if err != nil {
			return fmt.Errorf("mfa: list passkeys: %w", err)
		}
		u := passkeyUser{id: row.AccountID, passkeys: all}
		var used *webauthn.Credential
		if kind == CeremonyLogin {
			used, err = p.wa.ValidateDiscoverableLogin(func(_, _ []byte) (webauthn.User, error) { return u, nil }, data, parsed)
		} else {
			used, err = p.wa.ValidateLogin(u, data, parsed)
		}
		if err != nil {
			return refusal(err)
		}
		if err := q.UsePasskey(ctx, dbgen.UsePasskeyParams{ID: row.ID, SignCount: int64(used.Authenticator.SignCount), UserVerified: parsed.Response.AuthenticatorData.Flags.UserVerified()}); err != nil {
			return fmt.Errorf("mfa: use passkey: %w", err)
		}
		if err := passed(ctx, q, row.AccountID); err != nil {
			return err
		}
		out = Passkey{ID: row.ID, AccountID: row.AccountID, Method: amrOf(row.BackupEligible)}
		by.ID = &row.AccountID
		if used.Authenticator.CloneWarning {
			slog.WarnContext(ctx, "passkey sign count did not grow: it may be a copy", "credential_id", row.ID, "account_id", row.AccountID)
			if err := record(ctx, tx, by, row.AccountID, ActionSignCount, audit.Failure, map[string]any{
				"credential_id": row.ID, "stored": row.SignCount, "received": parsed.Response.AuthenticatorData.Counter,
			}); err != nil {
				return err
			}
		}
		if kind == CeremonyLogin {
			return nil // the caller audits the login
		}
		return record(ctx, tx, by, row.AccountID, ActionVerified, audit.Success, map[string]any{"factor": "passkey", "credential_id": row.ID})
	})
	if err != nil {
		return Passkey{AccountID: known}, err
	}
	return out, nil
}

// Enroll stores the new passkey made for BeginEnroll: its public key only.
// Audited, announced as mfa.enrolled, and told to the Account, since a
// passkey signs in without the password. Like ConfirmTOTP it proves
// possession of the new factor only: whether the IAM Session sessionID may
// enroll one is the caller's decision, but it must still be active: an MFA
// reset or a disabled Account ends it. label names the passkey for its
// owner.
func (p *Passkeys) Enroll(ctx context.Context, accountID, sessionID uuid.UUID, a Answer, label string, by audit.Actor) (Passkey, error) {
	return p.enrollIf(ctx, accountID, a, label, by, func(ctx context.Context, tx pgx.Tx) error {
		// An MFA reset takes the lock too, so it finds the passkey or ends the
		// session first.
		if err := lockAccount(ctx, tx, accountID); err != nil {
			return err
		}
		switch sess, err := dbgen.New(tx).GetActiveSession(ctx, sessionID); {
		case errors.Is(err, pgx.ErrNoRows) || (err == nil && sess.AccountID != accountID):
			return fmt.Errorf("%w: the session ended", ErrPasskey)
		case err != nil:
			return fmt.Errorf("mfa: get session: %w", err)
		}
		return nil
	})
}

// EnrollFirst is Enroll for an Account that cannot sign in with a passkey yet,
// so there is no IAM Session. allowed decides, in the transaction that stores
// the passkey.
func (p *Passkeys) EnrollFirst(ctx context.Context, accountID uuid.UUID, a Answer, label string, by audit.Actor, allowed func(context.Context, pgx.Tx) error) (Passkey, error) {
	return p.enrollIf(ctx, accountID, a, label, by, func(ctx context.Context, tx pgx.Tx) error {
		// allowed may take locks that come before the Account's.
		if err := allowed(ctx, tx); err != nil {
			return err
		}
		return lockAccount(ctx, tx, accountID)
	})
}

func lockAccount(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	if _, err := dbgen.New(tx).LockAccountStatus(ctx, id); err != nil {
		return fmt.Errorf("mfa: lock account: %w", err)
	}
	return nil
}

// HasSignInPasskey reports whether the Account has a passkey that can sign in
// without a password: one that has asked for a PIN, fingerprint or face.
func HasSignInPasskey(ctx context.Context, tx pgx.Tx, accountID uuid.UUID) (bool, error) {
	n, err := dbgen.New(tx).CountSignInPasskeys(ctx, accountID)
	if err != nil {
		return false, fmt.Errorf("mfa: count passkeys: %w", err)
	}
	return n > 0, nil
}

func (p *Passkeys) enrollIf(ctx context.Context, accountID uuid.UUID, a Answer, label string, by audit.Actor, allowed func(context.Context, pgx.Tx) error) (Passkey, error) {
	out, err := p.enroll(ctx, accountID, a, label, by, allowed)
	if errors.Is(err, ErrPasskey) {
		if rerr := p.refused(ctx, by, accountID, ActionEnrolled); rerr != nil {
			return Passkey{}, rerr
		}
	}
	return out, err
}

func (p *Passkeys) enroll(ctx context.Context, accountID uuid.UUID, a Answer, label string, by audit.Actor, allowed func(context.Context, pgx.Tx) error) (Passkey, error) {
	data, err := p.take(ctx, CeremonyEnroll, accountID, a)
	if err != nil {
		return Passkey{}, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(a.JSON)
	if err != nil {
		return Passkey{}, refusal(err)
	}
	cred, err := p.wa.CreateCredential(passkeyUser{id: accountID}, data, parsed)
	if err != nil {
		return Passkey{}, refusal(err)
	}
	row := dbgen.InsertPasskeyParams{
		ID: uuid.Must(uuid.NewV7()), AccountID: accountID, CredentialID: cred.ID, PublicKey: cred.PublicKey,
		SignCount: int64(cred.Authenticator.SignCount), BackupEligible: cred.Flags.BackupEligible, UserVerified: cred.Flags.UserVerified,
		Transports: make([]string, len(cred.Transport)), Label: pgtype.Text{String: label, Valid: label != ""},
	}
	for i, t := range cred.Transport {
		row.Transports[i] = string(t)
	}
	if id, err := uuid.FromBytes(cred.Authenticator.AAGUID); err == nil && id != uuid.Nil {
		row.Aaguid = uuid.NullUUID{UUID: id, Valid: true}
	}
	err = p.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := allowed(ctx, tx); err != nil {
			return err
		}
		n, err := q.InsertPasskey(ctx, row)
		if err != nil {
			return fmt.Errorf("mfa: store passkey: %w", err)
		}
		if n == 0 {
			return fmt.Errorf("%w: registered already", ErrPasskey)
		}
		if err := passed(ctx, q, accountID); err != nil {
			return err
		}
		details := map[string]any{"factor": "passkey", "credential_id": row.ID}
		if err := record(ctx, tx, by, accountID, ActionEnrolled, audit.Success, details); err != nil {
			return err
		}
		if err := announce(ctx, tx, accountID, ActionEnrolled, details); err != nil {
			return err
		}
		return session.PublishNotice(ctx, tx, nil, accountID, session.NoticePasskeyAdded, "", nil)
	})
	if err != nil {
		return Passkey{}, err
	}
	return Passkey{ID: row.ID, AccountID: accountID, Method: amrOf(row.BackupEligible)}, nil
}

// Hold returns ErrNotFound if the passkey was removed. Until tx ends it
// cannot be, so an MFA reset ends the IAM Session tx creates with it.
func (p *Passkeys) Hold(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	_, err := dbgen.New(tx).HoldPasskey(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("mfa: hold passkey: %w", err)
	}
	return nil
}

// refused audits a refused passkey in its own transaction.
func (p *Passkeys) refused(ctx context.Context, by audit.Actor, accountID uuid.UUID, action string) error {
	return p.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		return record(ctx, tx, by, accountID, action, audit.Failure, map[string]any{"factor": "passkey"})
	})
}

// refusal wraps the library's error with its details, for the log.
func refusal(err error) error {
	var perr *protocol.Error
	if errors.As(err, &perr) {
		return fmt.Errorf("%w: %s (%s)", ErrPasskey, perr.Details, perr.DevInfo)
	}
	return fmt.Errorf("%w: %w", ErrPasskey, err)
}

// amrOf is the amr value of a passkey (docs/03 §7).
func amrOf(backupEligible bool) string {
	if backupEligible {
		return token.AMRSoftwareKey
	}
	return token.AMRHardwareKey
}

// passkeyUser is an Account as the library sees it. The user handle that
// authenticators store is the Account ID: opaque, and no personal data.
type passkeyUser struct {
	id       uuid.UUID
	name     string
	passkeys []dbgen.WebauthnCredential
}

func (p *Passkeys) user(ctx context.Context, accountID uuid.UUID, name string) (passkeyUser, error) {
	u := passkeyUser{id: accountID, name: name}
	err := p.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		u.passkeys, err = dbgen.New(tx).ListPasskeys(ctx, accountID)
		return err
	})
	if err != nil {
		return u, fmt.Errorf("mfa: list passkeys: %w", err)
	}
	return u, nil
}

func (u passkeyUser) WebAuthnID() []byte          { return u.id[:] }
func (u passkeyUser) WebAuthnName() string        { return u.name }
func (u passkeyUser) WebAuthnDisplayName() string { return u.name }

func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential {
	out := make([]webauthn.Credential, len(u.passkeys))
	for i, c := range u.passkeys {
		out[i] = webauthn.Credential{
			ID: c.CredentialID, PublicKey: c.PublicKey,
			Flags:         webauthn.CredentialFlags{BackupEligible: c.BackupEligible},
			Authenticator: webauthn.Authenticator{SignCount: uint32(c.SignCount)}, // #nosec G115 -- stored from a uint32
		}
		for _, t := range c.Transports {
			out[i].Transport = append(out[i].Transport, protocol.AuthenticatorTransport(t))
		}
	}
	return out
}
