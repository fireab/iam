package safehttp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestAllowed(t *testing.T) {
	for addr, want := range map[string]bool{
		"93.184.216.34": true, "2606:4700::1111": true,
		"127.0.0.1": false, "::1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false,
		"169.254.169.254": false, "fe80::1": false, "fc00::1": false, "0.0.0.0": false, "::": false,
		"100.64.0.1": false, "224.0.0.1": false, "::ffff:10.0.0.1": false, "64:ff9b::a00:1": false,
		"2002:a00:1::1": false, "2001:0:a00:1::1": false, "fec0::1": false,
	} {
		if got := Allowed(netip.MustParseAddr(addr), false); got != want {
			t.Errorf("Allowed(%s) = %v, want %v", addr, got, want)
		}
	}
	if !Allowed(netip.MustParseAddr("127.0.0.1"), true) || Allowed(netip.MustParseAddr("10.0.0.1"), true) {
		t.Error("allowLoopback must allow loopback only")
	}
}

func TestCheckURL(t *testing.T) {
	for _, c := range []struct {
		url string
		dev bool
		ok  bool
	}{
		{"https://rp.example.com/logout", false, true},
		{"https://rp.example.com/logout?x=1", false, true},
		{"http://rp.example.com/logout", false, false},
		{"http://localhost:8080/logout", true, true},
		{"http://localhost:8080/logout", false, false},
		{"https://127.0.0.1/logout", false, false},
		{"https://10.0.0.5/logout", true, false},
		{"https://169.254.169.254/latest", false, false},
		{"https://rp.example.com/logout#x", false, false},
		{"https://user@rp.example.com/logout", false, false},
		{"/relative", false, false},
	} {
		if err := CheckURL(c.url, c.dev); (err == nil) != c.ok {
			t.Errorf("CheckURL(%q, dev=%v) = %v, want ok=%v", c.url, c.dev, err, c.ok)
		}
	}
}

// TestClientRefusesLoopbackAndRedirects: the strict client cannot reach a
// loopback server; the development one can, and does not follow redirects.
func TestClientRefusesLoopbackAndRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/target", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	strict := NewClient(2*time.Second, false)
	if resp, err := strict.Get(srv.URL); !errors.Is(err, ErrBlockedAddress) {
		if err == nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("strict client reached loopback: %v", err)
	}
	dev := NewClient(2*time.Second, true)
	resp, err := dev.Get(srv.URL + "/redirect")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("redirect followed: %d", resp.StatusCode)
	}
}
