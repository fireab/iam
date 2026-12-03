package oidcprovider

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
	goredis "github.com/redis/go-redis/v9"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/fireab/iam/internal/platform/redis"
)

// Errors of the authRequest store.
var (
	errAuthRequestNotFound = errors.New("oidcprovider: auth request not found or expired")
	errCodeNotFound        = errors.New("oidcprovider: authorization code invalid, expired or used")
	errCodeAlreadyIssued   = errors.New("oidcprovider: a code was already issued for this auth request")
	errNotDone             = errors.New("oidcprovider: auth request not authenticated")
	errAlreadyCompleted    = errors.New("oidcprovider: auth request already completed")
)

// authRequest is an authorization request between /oauth/authorize and the
// code exchange (docs/04 F1). It lives only in Redis (ar:{id}, 10 min,
// docs/05 §4): losing Redis interrupts logins in progress and nothing else
// (ADR 0006).
type authRequest struct {
	ID                  string                   `json:"id"`
	CreatedAt           time.Time                `json:"created_at"`
	ClientID            string                   `json:"client_id"`
	RedirectURI         string                   `json:"redirect_uri"`
	Scopes              []string                 `json:"scopes"`
	State               string                   `json:"state"`
	Nonce               string                   `json:"nonce"`
	ResponseType        oidc.ResponseType        `json:"response_type"`
	ResponseMode        oidc.ResponseMode        `json:"response_mode,omitempty"`
	CodeChallenge       string                   `json:"code_challenge"`
	CodeChallengeMethod oidc.CodeChallengeMethod `json:"code_challenge_method"`
	Prompt              []string                 `json:"prompt,omitempty"`
	MaxAge              *uint                    `json:"max_age,omitempty"`
	LoginHint           string                   `json:"login_hint,omitempty"`
	ACRValues           []string                 `json:"acr_values,omitempty"`
	UILocales           []string                 `json:"ui_locales,omitempty"`
	// HintSubject is the sub of a valid id_token_hint (verified by the
	// library): only a session of that Account may answer the request.
	HintSubject string `json:"hint_subject,omitempty"`

	// Set when the login finishes (Complete).
	Subject   string    `json:"subject,omitempty"`
	SessionID uuid.UUID `json:"session_id,omitzero"`
	// TenantID is the Grant's Tenant, set at code exchange (not stored).
	TenantID uuid.UUID `json:"-"`
	AuthTime time.Time `json:"auth_time,omitzero"`
	AMR      []string  `json:"amr,omitempty"`
	ACR      string    `json:"acr,omitempty"`

	// CodeIssued is set when the callback issues the code: one code per
	// request, so a replayed callback cannot mint a second one.
	CodeIssued bool `json:"code_issued,omitempty"`
}

var _ op.AuthRequest = (*authRequest)(nil)

func (a *authRequest) GetID() string                      { return a.ID }
func (a *authRequest) GetACR() string                     { return a.ACR }
func (a *authRequest) GetAMR() []string                   { return a.AMR }
func (a *authRequest) GetAudience() []string              { return []string{a.ClientID} }
func (a *authRequest) GetAuthTime() time.Time             { return a.AuthTime }
func (a *authRequest) GetClientID() string                { return a.ClientID }
func (a *authRequest) GetNonce() string                   { return a.Nonce }
func (a *authRequest) GetRedirectURI() string             { return a.RedirectURI }
func (a *authRequest) GetScopes() []string                { return a.Scopes }
func (a *authRequest) GetState() string                   { return a.State }
func (a *authRequest) GetSubject() string                 { return a.Subject }
func (a *authRequest) Done() bool                         { return a.Subject != "" }
func (a *authRequest) GetResponseType() oidc.ResponseType { return a.ResponseType }
func (a *authRequest) GetResponseMode() oidc.ResponseMode { return a.ResponseMode }

// GetCodeChallenge returns the PKCE challenge the code is bound to.
func (a *authRequest) GetCodeChallenge() *oidc.CodeChallenge {
	if a.CodeChallenge == "" {
		return nil
	}
	return &oidc.CodeChallenge{Challenge: a.CodeChallenge, Method: a.CodeChallengeMethod}
}

// fromOIDC copies a validated authorization request.
func fromOIDC(r *oidc.AuthRequest, now time.Time) *authRequest {
	return &authRequest{
		ID: newRequestID(), CreatedAt: now,
		ClientID: r.ClientID, RedirectURI: r.RedirectURI, Scopes: r.Scopes,
		State: r.State, Nonce: r.Nonce, ResponseType: r.ResponseType, ResponseMode: r.ResponseMode,
		CodeChallenge: r.CodeChallenge, CodeChallengeMethod: r.CodeChallengeMethod,
		Prompt: r.Prompt, MaxAge: r.MaxAge, LoginHint: r.LoginHint, ACRValues: r.ACRValues,
		UILocales: localeTags(r.UILocales),
	}
}

func localeTags(l oidc.Locales) []string {
	out := make([]string, len(l))
	for i, t := range l {
		out[i] = t.String()
	}
	return out
}

// Login is the result of a finished login, recorded with Complete.
type Login struct {
	Subject   string    // identity.Subject of the Account
	SessionID uuid.UUID // the IAM Session the login created or reused
	AuthTime  time.Time
	AMR       []string // e.g. ["pwd"]
	ACR       string
}

// authRequests stores AuthRequests and authorization codes in Redis.
//
//	ar:{id}          authRequest JSON, 10 min (redis.AuthRequestTTL)
//	code:{sha256}    the authRequest ID, 60 s (redis.CodeTTL), taken with
//	                 GETDEL so a code works once; only its hash is a key
type authRequests struct {
	rdb *redis.Client
	now func() time.Time
}

func newAuthRequests(rdb *redis.Client) *authRequests {
	return &authRequests{rdb: rdb, now: time.Now}
}

// create stores a new authRequest for a validated authorization request.
func (s *authRequests) create(ctx context.Context, r *oidc.AuthRequest, hintSubject string) (*authRequest, error) {
	ar := fromOIDC(r, s.now())
	ar.HintSubject = hintSubject
	b, err := json.Marshal(ar)
	if err != nil {
		return nil, fmt.Errorf("oidcprovider: encode auth request: %w", err)
	}
	ok, err := s.rdb.SetNX(ctx, redis.AuthRequestKey(ar.ID), b, redis.AuthRequestTTL).Result()
	if err != nil {
		return nil, fmt.Errorf("oidcprovider: store auth request: %w", err)
	}
	if !ok {
		return nil, errors.New("oidcprovider: auth request ID collision")
	}
	return ar, nil
}

// get returns the authRequest, or errAuthRequestNotFound once it expired.
func (s *authRequests) get(ctx context.Context, id string) (*authRequest, error) {
	b, err := s.rdb.Get(ctx, redis.AuthRequestKey(id)).Bytes()
	if redis.IsNil(err) {
		return nil, errAuthRequestNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("oidcprovider: read auth request: %w", err)
	}
	var ar authRequest
	if err := json.Unmarshal(b, &ar); err != nil {
		return nil, fmt.Errorf("oidcprovider: decode auth request: %w", err)
	}
	return &ar, nil
}

// complete records the finished login. A request is completed once; a
// second login for the same request (another tab, a replay) is refused.
func (s *authRequests) complete(ctx context.Context, id string, l Login) error {
	if l.Subject == "" || l.SessionID == uuid.Nil {
		return errors.New("oidcprovider: login without subject or session")
	}
	return s.update(ctx, id, func(ar *authRequest, remaining time.Duration) (time.Duration, error) {
		if ar.Done() {
			return 0, errAlreadyCompleted
		}
		ar.Subject, ar.SessionID, ar.AuthTime, ar.AMR, ar.ACR = l.Subject, l.SessionID, l.AuthTime, l.AMR, l.ACR
		return remaining, nil
	})
}

// saveCode binds a new authorization code to an authenticated request. The
// request then lives only as long as its code.
func (s *authRequests) saveCode(ctx context.Context, id, code string) error {
	return s.update(ctx, id, func(ar *authRequest, remaining time.Duration) (time.Duration, error) {
		switch {
		case !ar.Done():
			return 0, errNotDone
		case ar.CodeIssued:
			return 0, errCodeAlreadyIssued
		}
		ar.CodeIssued = true
		// Cut to the code's lifetime, never beyond the 10-minute end.
		return min(redis.CodeTTL, remaining), nil
	}, func(p goredis.Pipeliner) {
		p.Set(ctx, redis.CodeKey(codeHash(code)), id, redis.CodeTTL)
	})
}

// byCode consumes a code (GETDEL) and returns its authRequest.
func (s *authRequests) byCode(ctx context.Context, code string) (*authRequest, error) {
	id, err := s.rdb.GetDel(ctx, redis.CodeKey(codeHash(code))).Result()
	if redis.IsNil(err) {
		return nil, errCodeNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("oidcprovider: read code: %w", err)
	}
	ar, err := s.get(ctx, id)
	if errors.Is(err, errAuthRequestNotFound) {
		return nil, errCodeNotFound
	}
	return ar, err
}

func (s *authRequests) delete(ctx context.Context, id string) error {
	if err := s.rdb.Del(ctx, redis.AuthRequestKey(id)).Err(); err != nil {
		return fmt.Errorf("oidcprovider: delete auth request: %w", err)
	}
	return nil
}

// update changes an AuthRequest atomically (WATCH/MULTI). fn gets the
// entry's remaining lifetime and returns its new one, or a refusal; extra
// adds writes to the same transaction.
func (s *authRequests) update(ctx context.Context, id string, fn func(ar *authRequest, remaining time.Duration) (time.Duration, error), extra ...func(goredis.Pipeliner)) error {
	key := redis.AuthRequestKey(id)
	for range 3 {
		var refusal error
		err := s.rdb.Watch(ctx, func(tx *goredis.Tx) error {
			b, err := tx.Get(ctx, key).Bytes()
			if redis.IsNil(err) {
				refusal = errAuthRequestNotFound
				return nil
			}
			if err != nil {
				return err
			}
			remaining, err := tx.PTTL(ctx, key).Result()
			if err != nil {
				return err
			}
			var ar authRequest
			if err := json.Unmarshal(b, &ar); err != nil {
				return err
			}
			ttl, err := fn(&ar, remaining)
			if err != nil {
				refusal = err
				return nil
			}
			if ttl <= 0 {
				refusal = errAuthRequestNotFound // expired while we looked
				return nil
			}
			nb, err := json.Marshal(&ar)
			if err != nil {
				return err
			}
			_, err = tx.TxPipelined(ctx, func(p goredis.Pipeliner) error {
				p.Set(ctx, key, nb, ttl)
				for _, w := range extra {
					w(p)
				}
				return nil
			})
			return err
		}, key)
		if errors.Is(err, goredis.TxFailedErr) {
			continue
		}
		if err != nil {
			return fmt.Errorf("oidcprovider: update auth request: %w", err)
		}
		return refusal
	}
	return errors.New("oidcprovider: auth request: too much contention")
}

// newRequestID returns an unguessable ID (128 bits): it travels in the login
// URL, so it must not be enumerable.
func newRequestID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand.Read never fails (Go 1.24+)
	return base64.RawURLEncoding.EncodeToString(b)
}

func codeHash(code string) []byte {
	h := sha256.Sum256([]byte(code))
	return h[:]
}
