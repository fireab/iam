package mfa

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// rfcSecret is the SHA-1 seed of RFC 6238 Appendix B.
var rfcSecret = []byte("12345678901234567890")

// TestTOTPMatchesRFC6238 checks the algorithm against the RFC's test vectors
// (the last 6 of the 8 digits given there), which every standard
// authenticator app reproduces.
func TestTOTPMatchesRFC6238(t *testing.T) {
	for _, tc := range []struct {
		unix int64
		want string
	}{
		{59, "287082"}, {1111111109, "081804"}, {1111111111, "050471"},
		{1234567890, "005924"}, {2000000000, "279037"}, {20000000000, "353130"},
	} {
		if got := totpCode(rfcSecret, step(time.Unix(tc.unix, 0))); got != tc.want {
			t.Errorf("T=%d: code %s, want %s", tc.unix, got, tc.want)
		}
	}
}

func TestMatchStepWindow(t *testing.T) {
	now := time.Unix(1111111111, 0)
	cur := step(now)
	for d := int64(-3); d <= 3; d++ {
		got := matchStep(rfcSecret, totpCode(rfcSecret, cur+d), now)
		want := int64(-1)
		if d >= -1 && d <= 1 {
			want = cur + d
		}
		if got != want {
			t.Errorf("code from step %+d: matched %d, want %d", d, got, want)
		}
	}
	code := totpCode(rfcSecret, cur)
	if matchStep(rfcSecret, code[:3]+" "+code[3:], now) != cur {
		t.Error("a code typed with a space in the middle was not accepted")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if matchStep(rfcSecret, bad, now) != -1 {
			t.Errorf("%q matched", bad)
		}
	}
}

func TestOTPAuthURI(t *testing.T) {
	u, err := url.Parse(otpauthURI("Central IAM", "alice@example.com", rfcSecret))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Scheme != "otpauth" || u.Host != "totp" || !strings.HasPrefix(u.Path, "/Central IAM:alice@example.com") {
		t.Errorf("uri %s", u)
	}
	if q.Get("secret") != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" || q.Get("issuer") != "Central IAM" ||
		q.Get("digits") != "6" || q.Get("period") != "30" || q.Get("algorithm") != "SHA1" {
		t.Errorf("query %v", q)
	}
}

func TestNormalizeRecoveryCode(t *testing.T) {
	for _, in := range []string{"ABCDE-FGHJK", "abcde-fghjk", " abcde fghjk ", "ABCDEFGHJK"} {
		if got := normalizeRecoveryCode(in); got != "ABCDEFGHJK" {
			t.Errorf("%q -> %q", in, got)
		}
	}
}

func TestEnrollmentLogValueRedactsSecret(t *testing.T) {
	e := Enrollment{Secret: "GEZDGNBVGY3TQOJQ", URI: "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ"}
	if s := e.LogValue().String(); strings.Contains(s, "GEZDGNBV") {
		t.Errorf("log value leaks the secret: %s", s)
	}
}
