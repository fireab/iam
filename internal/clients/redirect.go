package clients

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
)

// ErrInvalidRedirectURI is returned when registering a redirect URI that
// breaks the rules below.
var ErrInvalidRedirectURI = errors.New("clients: invalid redirect URI")

// maxRedirectURILen bounds a registered URI.
const maxRedirectURILen = 2000

// ValidateRedirectURI checks a redirect (or post-logout redirect) URI at
// registration (docs/08-security.md §1.2): an absolute https URL without
// user information or fragment. Development Clients may also use plain
// http on a loopback host (localhost, 127.0.0.1, [::1]). Requests are later
// matched against the registered strings exactly (RedirectURIAllowed), so
// no normalisation happens here: what is registered is what must be sent.
func ValidateRedirectURI(raw string, development bool) error {
	if raw == "" || len(raw) > maxRedirectURILen || strings.ContainsAny(raw, " \t\r\n\\") {
		return fmt.Errorf("%w: %q", ErrInvalidRedirectURI, raw)
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil || !u.IsAbs() || u.Host == "" || u.Opaque != "":
		return fmt.Errorf("%w: %q must be an absolute URL", ErrInvalidRedirectURI, raw)
	case u.User != nil:
		return fmt.Errorf("%w: %q must not contain user information", ErrInvalidRedirectURI, raw)
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return fmt.Errorf("%w: %q must not contain a fragment", ErrInvalidRedirectURI, raw)
	case strings.Contains(u.Host, "*"): // it would never match, and looks as if it did
		return fmt.Errorf("%w: %q must not have a wildcard host", ErrInvalidRedirectURI, raw)
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && development && isLoopback(u.Hostname()):
		return nil
	case u.Scheme == "http" && isLoopback(u.Hostname()):
		return fmt.Errorf("%w: %q: plain http is allowed only for development Clients", ErrInvalidRedirectURI, raw)
	default:
		return fmt.Errorf("%w: %q must use https", ErrInvalidRedirectURI, raw)
	}
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback() && (ip.Equal(net.IPv4(127, 0, 0, 1)) || ip.Equal(net.IPv6loopback))
}

// RedirectURIAllowed reports whether uri is one of the Client's registered
// redirect URIs, compared byte for byte: a different case, a trailing slash,
// an added query or a different port is a different URI.
func (c *Client) RedirectURIAllowed(uri string) bool {
	return slices.Contains(c.RedirectURIs, uri)
}

// PostLogoutRedirectURIAllowed is RedirectURIAllowed for RP-initiated
// logout's post_logout_redirect_uri.
func (c *Client) PostLogoutRedirectURIAllowed(uri string) bool {
	return slices.Contains(c.PostLogoutRedirectURIs, uri)
}
