package web

import (
	"net/http"

	"github.com/google/uuid"
)

// APICSRF is the X-CSRF-Token of the /me endpoints for a browser, as the
// account portal's pages will carry it (M6).
func (l *Login) APICSRF(r *http.Request, sessionID uuid.UUID) string {
	c, err := r.Cookie(csrfCookie)
	if err != nil {
		return ""
	}
	return l.csrfToken(c.Value, apiCSRF(sessionID))
}
