package policy

import (
	"math"
	"strings"
	"testing"
)

func TestContrast(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want float64
	}{{"#000000", "#ffffff", 21}, {"#FFFFFF", "#FFFFFF", 1}, {"#767676", "#FFFFFF", 4.54}, {"#777777", "#FFFFFF", 4.48}} {
		if got := Contrast(c.a, c.b); math.Abs(got-c.want) > 0.01 {
			t.Errorf("Contrast(%s, %s) = %.2f, want %.2f", c.a, c.b, got, c.want)
		}
	}
}

// TestBrandingColors: a colour on which white text cannot be read is refused,
// and every other one gets a shade for the dark card.
func TestBrandingColors(t *testing.T) {
	for color, ok := range map[string]bool{"#767676": true, "#1f7a4d": true, "#000000": true, "#777777": false, "#FFD400": false, "#FFFFFF": false} {
		for _, b := range []*Branding{{PrimaryColor: &color}, {AccentColor: &color}} {
			err := ValidateTenant(Policy{Branding: b})
			if (err == nil) != ok || err != nil && !strings.Contains(err.Error(), "contrast of at least 4.5:1") {
				t.Errorf("%s: %v", color, err)
			}
		}
		if dark := OnDark(color); !colorPattern.MatchString(dark) || Contrast(dark, darkCard) < minContrast {
			t.Errorf("OnDark(%s) = %s", color, dark)
		}
	}
	if got := OnDark("#FFD400"); got != "#FFD400" {
		t.Errorf("a light colour became %s", got)
	}
}
