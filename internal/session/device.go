package session

import "strings"

// maxUserAgent bounds the stored User-Agent: it is client-controlled.
const maxUserAgent = 512

// DeviceLabel names a browser for the device list from its User-Agent,
// e.g. "Firefox on Linux" (docs/05 §2.4 device_label). It is a hint for the
// Account owner, not an identification: an unknown browser or system gives
// a partial label or "".
func DeviceLabel(userAgent string) string {
	ua := strings.ToLower(userAgent)
	browser := firstMatch(ua, []match{
		{"edg/", "Edge"}, {"edgios/", "Edge"}, {"edga/", "Edge"}, {"opr/", "Opera"}, {"firefox/", "Firefox"}, {"fxios/", "Firefox"},
		{"crios/", "Chrome"}, {"chrome/", "Chrome"}, {"chromium/", "Chromium"}, {"safari/", "Safari"},
	})
	system := firstMatch(ua, []match{
		{"iphone", "iPhone"}, {"ipad", "iPad"}, {"android", "Android"}, {"cros", "ChromeOS"},
		{"windows", "Windows"}, {"mac os x", "macOS"}, {"macintosh", "macOS"}, {"linux", "Linux"},
	})
	switch {
	case browser != "" && system != "":
		return browser + " on " + system
	case browser != "":
		return browser
	default:
		return system
	}
}

type match struct{ needle, name string }

func firstMatch(s string, ms []match) string {
	for _, m := range ms {
		if strings.Contains(s, m.needle) {
			return m.name
		}
	}
	return ""
}

// cleanUserAgent is the User-Agent as stored: valid UTF-8 (a header may
// carry any byte, a text column may not) and at most maxUserAgent bytes.
func cleanUserAgent(ua string) string {
	return truncate(strings.ToValidUTF8(ua, "\uFFFD"), maxUserAgent)
}

// truncate cuts s to at most n bytes, on a rune boundary.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !isRuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }
