package identity

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- SHA-1 is what the HIBP range API is keyed by, not a password hash
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/text/unicode/norm"
)

// Password policy errors. They are safe to show to the user.
var (
	ErrPasswordInvalid  = errors.New("identity: password is not valid text")
	ErrPasswordTooShort = errors.New("identity: password is too short")
	ErrPasswordTooLong  = errors.New("identity: password is too long")
	ErrPasswordBreached = errors.New("identity: password appears in a list of breached passwords")
)

// Password length rules (docs/08 §2): at least 8 characters (a Tenant may
// require more), no composition rules. The maximum only bounds the work.
const (
	MinPasswordLength = 8
	maxPasswordLength = 256
)

// NormalizePassword puts a password in Unicode NFC before it is counted,
// checked or hashed, so "ä" typed as one character or as "a" plus a
// combining mark is the same password (NIST SP 800-63B §5.1.1.2).
func NormalizePassword(password string) string { return norm.NFC.String(password) }

// PasswordLength is the length the policy counts: Unicode code points of the
// normalised password, so "pässwörd" is 8 like "password".
func PasswordLength(password string) int { return utf8.RuneCountInString(NormalizePassword(password)) }

// CheckPasswordLength applies the length rules with the given minimum (the
// Tenant's, never below MinPasswordLength).
func CheckPasswordLength(password string, minLength int) error {
	n := PasswordLength(password)
	switch {
	case !utf8.ValidString(password):
		return ErrPasswordInvalid
	case n < max(minLength, MinPasswordLength):
		return ErrPasswordTooShort
	case n > maxPasswordLength:
		return ErrPasswordTooLong
	}
	return nil
}

// BreachChecker reports whether a password is known from breaches.
type BreachChecker interface {
	Breached(ctx context.Context, password string) (bool, error)
}

//go:embed data/common-passwords.txt
var commonPasswordsFile []byte

// commonPasswords is the embedded offline baseline, lowercased.
var commonPasswords = func() map[string]bool {
	m := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(commonPasswordsFile))
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" && !strings.HasPrefix(line, "#") {
			m[line] = true
		}
	}
	return m
}()

// isCommonPassword reports whether the password is on the embedded list of
// the most common passwords (case-insensitive). Offline; never fails.
func isCommonPassword(password string) bool { return commonPasswords[strings.ToLower(password)] }

// HIBPURL is the Have I Been Pwned range API (k-anonymity).
const HIBPURL = "https://api.pwnedpasswords.com/range/"

// HIBP checks the Have I Been Pwned Pwned Passwords range API: only the
// first 5 hex characters of the password's SHA-1 leave the IAM, and the
// response is padded so its size does not reveal the answer.
type HIBP struct {
	BaseURL string // HIBPURL, or a test server
	Client  *http.Client
}

// NewHIBP returns a client with a short timeout (a slow API must not hold
// up a password change) that does not follow redirects.
func NewHIBP() *HIBP {
	return &HIBP{BaseURL: HIBPURL, Client: &http.Client{
		Timeout:       2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// maxHIBPResponse bounds a range response (a padded range is about 30 KB).
const maxHIBPResponse = 1 << 20

// Breached reports whether the password's SHA-1 appears in the range.
func (c *HIBP) Breached(ctx context.Context, password string) (bool, error) {
	sum := sha1.Sum([]byte(password)) // #nosec G401 -- HIBP keys by SHA-1; nothing is stored
	full := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix, suffix := full[:5], full[5:]
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+prefix, nil)
	if err != nil {
		return false, fmt.Errorf("identity: hibp request: %w", err)
	}
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "central-iam")
	resp, err := c.Client.Do(req)
	if err != nil {
		return false, fmt.Errorf("identity: hibp: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("identity: hibp: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHIBPResponse+1))
	if err != nil {
		return false, fmt.Errorf("identity: hibp read: %w", err)
	}
	if len(body) > maxHIBPResponse {
		return false, errors.New("identity: hibp: response too large")
	}
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		s, count, ok := strings.Cut(strings.TrimSpace(sc.Text()), ":")
		// Padding lines have a count of 0.
		if ok && s == suffix && count != "0" {
			return true, nil
		}
	}
	if err := sc.Err(); err != nil {
		return false, fmt.Errorf("identity: hibp read: %w", err)
	}
	return false, nil
}

// BreachCheck combines the offline list with an optional online checker.
// If the online check fails, it fails open: the password is accepted (the
// offline list still applied), the failure is counted and logged. A down
// third-party API must not stop every password change; docs/08 §2 records
// this decision.
type BreachCheck struct {
	online   BreachChecker // nil: offline list only
	failures prometheus.Counter
}

// NewBreachCheck returns the check; online may be nil.
func NewBreachCheck(online BreachChecker) *BreachCheck {
	return &BreachCheck{online: online, failures: prometheus.NewCounter(prometheus.CounterOpts{
		Name: "iam_breach_check_errors_total",
		Help: "Online breached-password checks that failed (the password was accepted on the offline list only).",
	})}
}

// Collectors returns the check's metrics.
func (b *BreachCheck) Collectors() []prometheus.Collector { return []prometheus.Collector{b.failures} }

// Breached reports whether the password is breached. It never returns an
// error: see the fail-open rule above.
func (b *BreachCheck) Breached(ctx context.Context, password string) bool {
	if isCommonPassword(password) {
		return true
	}
	if b.online == nil {
		return false
	}
	found, err := b.online.Breached(ctx, password)
	if err != nil {
		b.failures.Inc()
		slog.WarnContext(ctx, "breached-password check unavailable; accepted on the offline list", "err", err)
		return false
	}
	return found
}
