package httpapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/platform/crypto"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

const (
	idempotencyHeader = "Idempotency-Key"
	maxIdempotencyKey = 255
	// idempotencyLease is how long a request that never answered (a crash)
	// holds its key. It must be longer than idempotencyRun, or a retry could
	// run beside the first request.
	idempotencyLease = time.Minute
	// idempotencyRun is how long a POST may run: the server's write timeout,
	// after which the caller cannot get the answer anyway.
	idempotencyRun  = 30 * time.Second
	idempotencyKept = 24 * time.Hour
	storeTimeout    = 10 * time.Second
)

// Idempotency keeps the answers of POSTs by their Idempotency-Key (docs/07 §1).
type Idempotency struct {
	pool    *db.Pool
	keyring *crypto.Keyring
}

// NewIdempotency returns the store.
func NewIdempotency(pool *db.Pool, keyring *crypto.Keyring) *Idempotency {
	return &Idempotency{pool: pool, keyring: keyring}
}

// answer is a kept response. The body and headers are sealed: an answer may
// show a secret once.
type answer struct {
	Status      int    `json:"-"`
	ContentType string `json:"content_type"`
	ETag        string `json:"etag,omitempty"`
	Location    string `json:"location,omitempty"`
	Body        []byte `json:"body"`
}

// Refusals of a key.
var (
	errKeyMissing = &Error{Status: http.StatusBadRequest, Code: "idempotency_key_missing", Title: "Idempotency-Key is required",
		Detail: "Send a value of 1 to 255 visible ASCII characters, new for each intended change"}
	errKeyBusy   = &Error{Status: http.StatusConflict, Code: "idempotency_in_progress", Title: "The first request with this key is still running"}
	errKeyReused = &Error{Status: http.StatusUnprocessableEntity, Code: "idempotency_key_reused", Title: "The key was used with another request"}
)

// idempotent runs a POST once per caller and key, and answers a repeated one
// with the first answer. A failure on our side is not kept: the retry runs.
func (h *handler) idempotent(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		key := r.Header.Get(idempotencyHeader)
		if !validKey(key) || len(r.Header.Values(idempotencyHeader)) != 1 {
			h.writeError(w, r, errKeyMissing)
			return
		}
		who := keyOwner(r.Context())
		if who == "" || h.Idempotency == nil {
			h.writeError(w, r, errors.New("httpapi: a POST without a caller or a key store"))
			return
		}
		raw, _ := r.Context().Value(bodyKey{}).([]byte)
		claim, err := h.Idempotency.claim(r.Context(), who, key, requestBytes(r, raw))
		if err != nil {
			h.writeError(w, r, err)
			return
		}
		if claim.kept != nil {
			claim.kept.write(w)
			return
		}
		// The outcome is stored even if the caller hangs up or next panics.
		ctx := context.WithoutCancel(r.Context())
		done := false
		defer func() {
			if !done {
				claim.release(ctx)
			}
		}()
		rec := &recorder{header: http.Header{}, status: http.StatusOK}
		run, cancel := context.WithTimeout(r.Context(), idempotencyRun)
		defer cancel()
		next.ServeHTTP(rec, r.WithContext(run))
		a := answer{Status: rec.status, ContentType: rec.header.Get("Content-Type"), ETag: rec.header.Get("ETag"),
			Location: rec.header.Get("Location"), Body: rec.body.Bytes()}
		if a.Status < 500 && a.Status != http.StatusTooManyRequests {
			if err := claim.keep(ctx, a); err != nil {
				// The change is made: answer it. The key stays claimed for its lease.
				slog.ErrorContext(ctx, "idempotent answer not kept", "err", err)
			}
			done = true
		}
		for k, v := range rec.header {
			w.Header()[k] = v
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(rec.status)
		_, _ = w.Write(a.Body)
	})
}

// keyOwner names the caller whose key it is; empty if there is none.
func keyOwner(ctx context.Context) string {
	if c, ok := CallerFrom(ctx); ok {
		return "client:" + c.ClientID.String()
	}
	if c, ok := AccountFrom(ctx); ok {
		return "account:" + c.AccountID.String()
	}
	if c, ok := PlatformFrom(ctx); ok {
		return "platform:" + c.AccountID.String()
	}
	return ""
}

func validKey(key string) bool {
	if key == "" || len(key) > maxIdempotencyKey {
		return false
	}
	for i := range len(key) {
		if key[i] < 0x21 || key[i] > 0x7e {
			return false
		}
	}
	return true
}

// requestBytes is what makes two requests the same one.
func requestBytes(r *http.Request, body []byte) []byte {
	return append([]byte(r.Method+" "+r.URL.RequestURI()+"\n"), body...)
}

// claim is one request's hold on a key, or the answer kept for it.
type claim struct {
	store       *Idempotency
	caller, key string
	mac         []byte
	kept        *answer
}

func (i *Idempotency) mac(request []byte, version int) ([]byte, error) {
	k, err := i.keyring.DeriveKeyAt(crypto.PurposeIdempotency, version)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, k)
	m.Write(request)
	return m.Sum(nil), nil
}

func aad(caller, key string) []byte { return []byte("idempotency:" + caller + ":" + key) }

func (i *Idempotency) claim(ctx context.Context, caller, key string, request []byte) (*claim, error) {
	version := i.keyring.CurrentVersion()
	mac, err := i.mac(request, version)
	if err != nil {
		return nil, err
	}
	c := &claim{store: i, caller: caller, key: key, mac: mac}
	err = i.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		n, err := q.ClaimIdempotencyKey(ctx, dbgen.ClaimIdempotencyKeyParams{
			Caller: caller, Key: key, RequestMac: mac, KeyVersion: int32(version), LeaseSeconds: idempotencyLease.Seconds(), // #nosec G115 -- small
		})
		if err != nil || n == 1 {
			return err
		}
		row, err := q.GetIdempotencyKey(ctx, dbgen.GetIdempotencyKeyParams{Caller: caller, Key: key})
		if errors.Is(err, pgx.ErrNoRows) {
			return errKeyBusy // released this moment
		}
		if err != nil {
			return err
		}
		// Under the key the first request was hashed with.
		same, err := i.mac(request, int(row.KeyVersion))
		if err != nil {
			return err
		}
		if !hmac.Equal(same, row.RequestMac) {
			return errKeyReused
		}
		if !row.StatusCode.Valid {
			return errKeyBusy
		}
		plain, err := i.keyring.Open(row.ResponseEnc, int(row.KeyVersion), aad(caller, key))
		if err != nil {
			return err
		}
		c.kept = &answer{Status: int(row.StatusCode.Int32)}
		return json.Unmarshal(plain, c.kept)
	})
	if err != nil {
		var refused *Error
		if errors.As(err, &refused) {
			return nil, refused
		}
		return nil, fmt.Errorf("httpapi: idempotency key: %w", err)
	}
	return c, nil
}

func (c *claim) keep(ctx context.Context, a answer) error {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	plain, err := json.Marshal(a)
	if err != nil {
		return err
	}
	sealed, _, err := c.store.keyring.Seal(plain, aad(c.caller, c.key)) // the version claim stored: it changes only with a restart
	if err != nil {
		return err
	}
	return c.store.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		return dbgen.New(tx).AnswerIdempotencyKey(ctx, dbgen.AnswerIdempotencyKeyParams{
			Caller: c.caller, Key: c.key, RequestMac: c.mac, ResponseEnc: sealed, KeepSeconds: idempotencyKept.Seconds(),
			StatusCode: pgtype.Int4{Int32: int32(a.Status), Valid: true}, // #nosec G115 -- an HTTP status
		})
	})
}

func (c *claim) release(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	if err := c.store.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		return dbgen.New(tx).ReleaseIdempotencyKey(ctx, dbgen.ReleaseIdempotencyKeyParams{Caller: c.caller, Key: c.key, RequestMac: c.mac})
	}); err != nil {
		slog.ErrorContext(ctx, "idempotency key not released", "err", err)
	}
}

func (a *answer) write(w http.ResponseWriter) {
	if a.ContentType != "" { // a 204 has none
		w.Header().Set("Content-Type", a.ContentType)
	}
	if a.ETag != "" {
		w.Header().Set("ETag", a.ETag)
	}
	if a.Location != "" {
		w.Header().Set("Location", a.Location)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(a.Status)
	_, _ = w.Write(a.Body)
}

// recorder holds an answer back until it is kept.
type recorder struct {
	header http.Header
	status int
	wrote  bool
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) WriteHeader(status int) {
	if !r.wrote {
		r.status, r.wrote = status, true
	}
}

func (r *recorder) Write(b []byte) (int, error) {
	r.wrote = true
	return r.body.Write(b)
}
