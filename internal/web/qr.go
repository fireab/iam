package web

import (
	"fmt"
	"html/template"
	"strings"

	"rsc.io/qr"
)

// qrQuietZone is the blank border QR readers need, in modules.
const qrQuietZone = 4

// qrSVG renders text as an inline SVG QR code (error correction M). It is
// drawn inline rather than served as an image: the page's CSP allows no
// data: images, and the otpauth URI (with the TOTP secret) never leaves
// this response. The markup is built from numbers only.
func qrSVG(text string) (template.HTML, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", fmt.Errorf("web: qr code: %w", err)
	}
	n := code.Size + 2*qrQuietZone
	var path strings.Builder
	for y := range code.Size {
		for x := range code.Size {
			if code.Black(x, y) {
				fmt.Fprintf(&path, "M%d %dh1v1h-1z", x+qrQuietZone, y+qrQuietZone)
			}
		}
	}
	svg := fmt.Sprintf(`<svg class="qr" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" role="img" aria-hidden="true" shape-rendering="crispEdges">`+
		`<rect width="%d" height="%d" fill="#fff"/><path d="%s" fill="#000"/></svg>`, n, n, n, n, path.String())
	return template.HTML(svg), nil // #nosec G203 -- built from integers only, no user input
}
