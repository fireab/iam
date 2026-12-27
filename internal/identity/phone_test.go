package identity

import "testing"

func TestNormalizePhone(t *testing.T) {
	for _, tc := range []struct{ raw, region, want string }{
		{"+251911234567", "", "+251911234567"},
		{" +251 91 123 4567 ", "", "+251911234567"},
		{"0911 234 567", "ET", "+251911234567"},
		{"00251911234567", "ET", "+251911234567"},
		{"+1 650 253 0000", "ET", "+16502530000"},
		{"0911234567", "", ""},      // no country
		{"+251111234567", "ET", ""}, // a fixed line in Addis Ababa
		{"+44 909 8790000", "", ""}, // premium rate
		{"+1 800 253 0000", "", ""}, // toll free
		{"+251911234567;ext=5", "", ""},
		{"ana@example.com", "ET", ""},
		{"", "ET", ""},
		{"+2519112345670000000000000000000000000000000000", "ET", ""},
	} {
		got, err := NormalizePhone(tc.raw, tc.region)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("NormalizePhone(%q, %q) = %q, %v; want %q", tc.raw, tc.region, got, err, tc.want)
		}
	}
	if c := PhoneCountry("+251911234567"); c != "ET" {
		t.Errorf("country = %q", c)
	}
	if k, v, err := ParseIdentifier("Ana@Example.com", "ET"); k != KindEmail || v != "ana@example.com" || err != nil {
		t.Errorf("email: %v %q %v", k, v, err)
	}
	if k, v, err := ParseIdentifier("0911234567", "ET"); k != KindPhone || v != "+251911234567" || err != nil {
		t.Errorf("phone: %v %q %v", k, v, err)
	}
	if !ValidRegion("ET") || ValidRegion("XX") || ValidRegion("et") {
		t.Error("ValidRegion")
	}
}
