// Package safehttp makes outbound HTTP requests to URLs that Clients and
// Tenants register (back-channel logout, webhooks) without
// letting them reach the IAM's own network (docs/08: no private, loopback
// or link-local addresses; redirects are not followed).
package safehttp

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"
)

// ErrBlockedAddress means the URL resolves to an address outbound requests
// may not reach.
var ErrBlockedAddress = errors.New("safehttp: address not allowed")

// blocked are ranges no registered URL may reach, besides what netip
// classifies as loopback, private, link-local, multicast or unspecified.
var blocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), // NAT64 can map to private IPv4
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2001::/32"), // Teredo embeds an IPv4 address
	netip.MustParsePrefix("2002::/16"), // 6to4 embeds an IPv4 address
	netip.MustParsePrefix("fec0::/10"), // deprecated site-local
}

// Allowed reports whether an outbound request may connect to ip. Loopback
// is allowed only when allowLoopback is set (development Clients, and
// webhooks when IAM_ENV is dev).
func Allowed(ip netip.Addr, allowLoopback bool) bool {
	ip = ip.Unmap()
	if ip.IsLoopback() {
		return allowLoopback
	}
	if !ip.IsValid() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, p := range blocked {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// CheckURL is the registration check of an outbound URL: absolute, no user
// information or fragment, https (plain http only to loopback for
// development), and a literal IP host must be allowed. Host names are
// checked again at every connection, after resolution.
func CheckURL(raw string, development bool) error {
	u, err := url.Parse(raw)
	switch {
	case err != nil || !u.IsAbs() || u.Host == "" || u.Opaque != "":
		return fmt.Errorf("safehttp: %q must be an absolute URL", raw)
	case u.User != nil:
		return fmt.Errorf("safehttp: %q must not contain user information", raw)
	case u.Fragment != "" || u.RawFragment != "":
		return fmt.Errorf("safehttp: %q must not contain a fragment", raw)
	}
	host := u.Hostname()
	loopback := LoopbackHost(host)
	if ip, err := netip.ParseAddr(host); err == nil {
		if !Allowed(ip, development) {
			return fmt.Errorf("%w: %q", ErrBlockedAddress, raw)
		}
	}
	switch {
	case loopback && !development:
		return fmt.Errorf("%w: %q: loopback is allowed only for development", ErrBlockedAddress, raw)
	case u.Scheme == "https", u.Scheme == "http" && development && loopback:
		return nil
	default:
		return fmt.Errorf("safehttp: %q must use https", raw)
	}
}

// LoopbackHost reports whether host names the loopback interface itself:
// "localhost" or a loopback IP literal. Only such a registered URL may be
// sent with a client that allows loopback, so a development Client cannot
// reach loopback through a public name that resolves to it.
func LoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// NewClient returns an HTTP client for registered URLs: every connection's
// resolved address is checked (so a host name cannot be pointed at the
// internal network later), redirects are not followed, and each request
// is bounded by timeout. allowLoopback is as in Allowed.
func NewClient(timeout time.Duration, allowLoopback bool) *http.Client {
	dialer := &net.Dialer{
		Timeout: timeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !Allowed(ap.Addr(), allowLoopback) {
				return fmt.Errorf("%w: %s", ErrBlockedAddress, address)
			}
			return nil
		},
	}
	transport := &http.Transport{
		Proxy:                 nil, // a proxy would hide the real destination from the check
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
