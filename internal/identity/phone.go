package identity

import (
	"errors"
	"strings"

	"github.com/nyaruka/phonenumbers"
)

// ErrInvalidPhone is returned for a value that is not a phone number that
// can receive SMS.
var ErrInvalidPhone = errors.New("identity: invalid phone number")

// maxPhoneInput bounds what is parsed: longer than any way to write one.
const maxPhoneInput = 40

// ValidRegion reports whether region is a country code (ISO 3166-1
// alpha-2, upper case) phone numbers can be read in.
func ValidRegion(region string) bool { return phonenumbers.GetSupportedRegions()[region] }

// NormalizePhone returns the stored form of a phone Identifier: E.164
// (docs/05 §2.1), so "0911 234 567" (with region "ET") and
// "+251911234567" are one Identifier. region is the country of numbers
// written without a country code; "" accepts international numbers only.
// Only mobile numbers (or ranges that do not tell mobile from fixed) are
// accepted: premium-rate and shared-cost numbers are how SMS fraud earns
// money (docs/08 §5).
func NormalizePhone(raw, region string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxPhoneInput {
		return "", ErrInvalidPhone
	}
	n, err := phonenumbers.Parse(raw, region)
	if err != nil || n.GetExtension() != "" || !phonenumbers.IsValidNumber(n) {
		return "", ErrInvalidPhone
	}
	switch phonenumbers.GetNumberType(n) {
	case phonenumbers.MOBILE, phonenumbers.FIXED_LINE_OR_MOBILE:
		return phonenumbers.Format(n, phonenumbers.E164), nil
	default:
		return "", ErrInvalidPhone
	}
}

// PhoneCountry is the country (ISO 3166-1 alpha-2) of a normalised phone
// number, "" if unknown.
func PhoneCountry(e164 string) string {
	n, err := phonenumbers.Parse(e164, "")
	if err != nil {
		return ""
	}
	return phonenumbers.GetRegionCodeForNumber(n)
}

// ParseIdentifier reads what a user typed to sign in: an email address if
// it has an "@", else a phone number (region as in NormalizePhone).
func ParseIdentifier(raw, region string) (Kind, string, error) {
	if strings.Contains(raw, "@") {
		v, err := NormalizeEmail(raw)
		return KindEmail, v, err
	}
	v, err := NormalizePhone(raw, region)
	return KindPhone, v, err
}
