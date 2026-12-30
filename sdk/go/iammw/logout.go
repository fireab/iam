package iammw

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"
)

// BackchannelLogoutEvent is the one event of a logout token (OIDC
// Back-Channel Logout 1.0 §2.4).
const BackchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// LogoutToken is a verified logout token.
type LogoutToken struct {
	SessionID string // sid: the IAM Session that ended
	Subject   string // sub, "" if absent
	TokenID   string // jti
	ExpiresAt time.Time
}

// VerifyLogoutToken verifies a logout token for the application registered
// as clientID (docs/13 §8.2): signature as for access tokens, typ
// logout+jwt, iss, aud containing clientID, iat not in the future, exp not
// passed (60 s skew), a jti, the back-channel logout event, a sid, and no
// nonce. The error is an *[Error].
func (v *Verifier) VerifyLogoutToken(ctx context.Context, token, clientID string) (*LogoutToken, error) {
	claims, jti, serr := v.verifySigned(ctx, token, "logout+jwt")
	if serr != nil {
		return nil, serr
	}
	if iss, ok := stringClaim(claims, "iss"); !ok || iss != v.cfg.Issuer {
		return nil, withID(invalid(ReasonIssuer), jti)
	}
	if !audienceHas(claims["aud"], clientID) {
		return nil, withID(invalid(ReasonAudience), jti)
	}
	now := v.cfg.Clock()
	iat, ok := numberClaim(claims, "iat")
	if !ok || iat.After(now.Add(v.skew)) {
		return nil, withID(invalid(ReasonClaims), jti)
	}
	exp, ok := numberClaim(claims, "exp")
	if !ok {
		return nil, withID(invalid(ReasonClaims), jti)
	}
	if now.After(exp.Add(v.skew)) {
		return nil, withID(invalid(ReasonExpired), jti)
	}
	if jti == "" {
		return nil, invalid(ReasonClaims)
	}
	var events map[string]json.RawMessage
	if raw, ok := claims["events"]; !ok || json.Unmarshal(raw, &events) != nil {
		return nil, withID(invalid(ReasonClaims), jti)
	}
	if _, ok := events[BackchannelLogoutEvent]; !ok {
		return nil, withID(invalid(ReasonClaims), jti)
	}
	if _, ok := claims["nonce"]; ok {
		return nil, withID(invalid(ReasonClaims), jti)
	}
	sid, ok := stringClaim(claims, "sid")
	if !ok || sid == "" {
		return nil, withID(invalid(ReasonClaims), jti)
	}
	sub, _ := stringClaim(claims, "sub")
	return &LogoutToken{SessionID: sid, Subject: sub, TokenID: jti, ExpiresAt: exp}, nil
}

// LogoutConfig configures [Verifier.BackchannelLogout].
type LogoutConfig struct {
	// ClientID is this application's client_id: the audience of its logout
	// tokens.
	ClientID string
	// End ends every local session with this sid. It must be idempotent: the
	// IAM retries every answer that is not 2xx.
	End func(ctx context.Context, sid, sub string) error
	// Seen remembers token IDs. Default: an in-memory [Deduper].
	Seen *Deduper
}

// BackchannelLogout is the handler of an application's backchannel_logout_uri
// (docs/13 §8.2). A valid, new logout token ends the sessions with its sid
// and is answered 200. A token seen before changes nothing and is answered
// 200 as well. An invalid token is 400; when the keys are not available it is
// 503 and when End fails 500, so the IAM retries. The endpoint takes no
// cookies and no CSRF token: its authority is the signature.
func (v *Verifier) BackchannelLogout(cfg LogoutConfig) http.Handler {
	if cfg.ClientID == "" || cfg.End == nil {
		panic("iammw: LogoutConfig needs ClientID and End")
	}
	seen := cfg.Seen
	if seen == nil {
		seen = NewDeduper()
	}
	var mu sync.Mutex
	running := map[string]bool{} // jti of deliveries whose End has not finished
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if r.ParseForm() != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		raw := r.PostForm.Get("logout_token") // the body only, never the query
		if raw == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		lt, err := v.VerifyLogoutToken(r.Context(), raw, cfg.ClientID)
		if err != nil {
			var e *Error
			if errors.As(err, &e) && e.Status == http.StatusServiceUnavailable {
				http.Error(w, http.StatusText(e.Status), e.Status)
				return
			}
			v.logRefusal(r, asError(err))
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		ttl := lt.ExpiresAt.Sub(v.cfg.Clock()) + 2*v.skew
		if ttl < time.Minute {
			ttl = time.Minute
		}
		// A duplicate that arrives while the first delivery is still ending the
		// sessions must not be told "done": if the first fails, the IAM would
		// have seen a 200 and never retry. It is asked to come back.
		mu.Lock()
		if running[lt.TokenID] {
			mu.Unlock()
			w.Header().Set("Retry-After", "1")
			http.Error(w, "in progress", http.StatusServiceUnavailable)
			return
		}
		running[lt.TokenID] = true
		mu.Unlock()
		defer func() {
			mu.Lock()
			delete(running, lt.TokenID)
			mu.Unlock()
		}()
		if !seen.FirstSeen(lt.TokenID, ttl) {
			w.WriteHeader(http.StatusOK) // done before: nothing to do again
			return
		}
		if err := cfg.End(r.Context(), lt.SessionID, lt.Subject); err != nil {
			seen.forget(lt.TokenID) // the retry must be able to run
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
}

func asError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return invalid(ReasonMalformed)
}
