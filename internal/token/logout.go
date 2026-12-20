package token

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"
)

// TypeLogoutToken is the typ header of logout tokens (OIDC Back-Channel
// Logout 1.0 §2.4), so they cannot be confused with ID tokens.
const TypeLogoutToken = "logout+jwt" // #nosec G101 -- a JWS typ header value, not a credential

// BackchannelLogoutEvent is the logout token's one event (§2.4).
const BackchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// LogoutTokenLifetime bounds how long a logout token is accepted.
const LogoutTokenLifetime = 2 * time.Minute

// Logout is what a logout token says: the IAM Session (sid) of the
// Account (sub) has ended for the Client (aud).
type Logout struct {
	Issuer    string
	ClientID  string // the public client_id: the audience
	Subject   string // identity.Subject of the Account
	SessionID string // the IAM Session, as in the ID token's sid
}

// LogoutToken returns a signed logout token (OIDC Back-Channel Logout 1.0
// §2.4): iss, aud, iat, exp, jti, sub, sid and the back-channel logout
// event, never a nonce, typed logout+jwt.
func LogoutToken(ctx context.Context, s Signer, l Logout, now time.Time) (string, error) {
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", fmt.Errorf("logout token: %w", err)
	}
	payload, err := json.Marshal(map[string]any{
		"iss": l.Issuer, "aud": l.ClientID, "sub": l.Subject, "sid": l.SessionID,
		"iat": now.Unix(), "exp": now.Add(LogoutTokenLifetime).Unix(),
		"jti":    base64.RawURLEncoding.EncodeToString(jti),
		"events": map[string]any{BackchannelLogoutEvent: map[string]any{}},
	})
	if err != nil {
		return "", fmt.Errorf("logout token: %w", err)
	}
	return SignWithType(ctx, s, TypeLogoutToken, payload)
}
