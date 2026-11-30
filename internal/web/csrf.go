package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
)

// csrfCookie holds a random per-browser value. A form's token is the HMAC of
// that value and the AuthRequest ID, so a token works only in the browser
// that loaded the page, for that sign-in request. A cross-site page can
// neither read nor set a __Host- cookie, which also stops login CSRF
// (logging the victim into the attacker's Account). docs/08 §4.
const csrfCookie = "__Host-iam_csrf"

// csrfHeader carries the token on htmx requests (hx-headers).
const csrfHeader = "X-CSRF-Token"

// csrfCookieValue returns the browser's CSRF cookie value, setting a new
// one when it is missing.
func (l *Login) csrfCookieValue(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(csrfCookie); err == nil && len(c.Value) == 43 {
		return c.Value
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read never fails (Go 1.24+)
	v := base64.RawURLEncoding.EncodeToString(b)
	http.SetCookie(w, &http.Cookie{
		Name: csrfCookie, Value: v, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	return v
}

func (l *Login) csrfToken(cookieValue, authRequestID string) string {
	m := hmac.New(sha256.New, l.cfg.CSRFKey)
	m.Write([]byte("login-csrf\x00" + cookieValue + "\x00" + authRequestID))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// checkCSRF accepts a state-changing request only from our own origin
// (Origin header, or Sec-Fetch-Site when a browser sends no Origin) and
// with the token for this browser and sign-in request.
func (l *Login) checkCSRF(r *http.Request, authRequestID string) bool {
	switch origin := r.Header.Get("Origin"); {
	case origin != "":
		if origin != l.origin {
			return false
		}
	case r.Header.Get("Sec-Fetch-Site") != "same-origin":
		return false
	}
	c, err := r.Cookie(csrfCookie)
	if err != nil || c.Value == "" {
		return false
	}
	got := r.PostFormValue("csrf")
	if got == "" {
		got = r.Header.Get(csrfHeader)
	}
	return hmac.Equal([]byte(got), []byte(l.csrfToken(c.Value, authRequestID)))
}
