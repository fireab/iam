package policy

import (
	"fmt"
	"math"
	"strconv"
)

// The colours of the login pages. A Tenant's colours are the background of
// buttons with white text, and links on a white card; in dark mode the links
// are on darkCard, in a lighter shade (OnDark).
const (
	white    = "#FFFFFF"
	darkCard = "#171B21" // --card in internal/web/static/login.css
	// minContrast is WCAG 2.2 AA for text.
	minContrast = 4.5
)

// Contrast is the WCAG contrast ratio of two colours like #1F7A4D: 1 to 21.
func Contrast(a, b string) float64 {
	x, y := luminance(a), luminance(b)
	return (max(x, y) + 0.05) / (min(x, y) + 0.05)
}

func luminance(color string) float64 {
	sum := 0.0
	for i, weight := range [3]float64{0.2126, 0.7152, 0.0722} {
		c := float64(channel(color, i)) / 255
		if c <= 0.04045 {
			c /= 12.92
		} else {
			c = math.Pow((c+0.055)/1.055, 2.4)
		}
		sum += weight * c
	}
	return sum
}

// channel is the red (0), green (1) or blue (2) part of a valid colour.
func channel(color string, i int) uint64 {
	n, _ := strconv.ParseUint(color[1+2*i:3+2*i], 16, 8) // colorPattern has checked it
	return n
}

// OnDark is the colour, mixed with as little white as makes it readable on
// the dark card.
func OnDark(color string) string {
	out := color
	for part := uint64(1); Contrast(out, darkCard) < minContrast && part <= 20; part++ {
		out = "#"
		for i := range 3 {
			c := channel(color, i)
			out += fmt.Sprintf("%02X", c+(255-c)*part/20)
		}
	}
	return out
}

func checkColor(errs *fieldList, field string, v *string) {
	n := len(*errs)
	checkPattern(errs, field, v, colorPattern, "a color like #1F7A4D")
	if v == nil || len(*errs) > n {
		return
	}
	if c := Contrast(*v, white); c < minContrast {
		// Rounded down: 4.49 is not shown as enough.
		errs.add(field, "must have a contrast of at least %.1f:1 with white, not %.1f:1", minContrast, math.Floor(c*10)/10)
	}
}
