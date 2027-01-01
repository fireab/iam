// Package locale has the languages of the pages and messages, and how each
// writes a time.
package locale

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/text/language"
)

// Default is used when nothing says which language a person reads.
const Default = "en"

// All are the languages every text exists in.
var All = []string{"en", "am"}

// Supported reports whether there are texts in the language of a tag like am
// or am-ET.
func Supported(tag language.Tag) bool {
	base, sure := tag.Base() // und is a guess
	return sure == language.Exact && slices.Contains(All, base.String())
}

// Months as CLDR has them. Amharic pages show the Gregorian calendar too: the
// same date must read the same to everyone who talks about it.
var months = map[string][12]string{
	"en": {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"},
	"am": {"ጃንዩወሪ", "ፌብሩወሪ", "ማርች", "ኤፕሪል", "ሜይ", "ጁን", "ጁላይ", "ኦገስት", "ሴፕቴምበር", "ኦክቶበር", "ኖቬምበር", "ዲሴምበር"},
}

// Date is the day of t in UTC, like 31 Jan 2027.
func Date(locale string, t time.Time) string {
	lang, _, _ := strings.Cut(locale, "-")
	names, ok := months[lang]
	if !ok {
		names = months[Default]
	}
	t = t.UTC()
	return fmt.Sprintf("%d %s %d", t.Day(), names[t.Month()-1], t.Year())
}

// Minute is Date with the time of day, like 31 Jan 2027, 09:05 UTC.
func Minute(locale string, t time.Time) string {
	return Date(locale, t) + t.UTC().Format(", 15:04 UTC")
}

// Second is Minute with seconds.
func Second(locale string, t time.Time) string {
	return Date(locale, t) + t.UTC().Format(", 15:04:05 UTC")
}
