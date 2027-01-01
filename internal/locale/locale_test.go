package locale

import (
	"testing"
	"time"

	"golang.org/x/text/language"
)

func TestTimes(t *testing.T) {
	at := time.Date(2027, 2, 1, 1, 5, 9, 0, time.FixedZone("EAT", 3*60*60)) // still January in UTC
	for _, tc := range []struct{ locale, date, minute, second string }{
		{"en", "31 Jan 2027", "31 Jan 2027, 22:05 UTC", "31 Jan 2027, 22:05:09 UTC"},
		{"am-ET", "31 ጃንዩወሪ 2027", "31 ጃንዩወሪ 2027, 22:05 UTC", "31 ጃንዩወሪ 2027, 22:05:09 UTC"},
		{"fr", "31 Jan 2027", "31 Jan 2027, 22:05 UTC", "31 Jan 2027, 22:05:09 UTC"},
		{"", "31 Jan 2027", "31 Jan 2027, 22:05 UTC", "31 Jan 2027, 22:05:09 UTC"},
	} {
		if d, m, s := Date(tc.locale, at), Minute(tc.locale, at), Second(tc.locale, at); d != tc.date || m != tc.minute || s != tc.second {
			t.Errorf("%q: %q, %q, %q", tc.locale, d, m, s)
		}
	}
}

func TestEveryLanguage(t *testing.T) {
	for _, l := range All {
		if _, ok := months[l]; !ok {
			t.Errorf("%s has no month names", l)
		}
		if !Supported(language.MustParse(l + "-ET")) {
			t.Errorf("%s-ET is not supported", l)
		}
	}
	if Supported(language.French) || Supported(language.Und) {
		t.Error("a language without texts is supported")
	}
}
