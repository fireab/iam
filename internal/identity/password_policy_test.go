package identity

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestPasswordLength(t *testing.T) {
	cases := []struct {
		pw   string
		min  int
		want error
	}{
		{"1234567", 0, ErrPasswordTooShort},
		{"12345678", 0, nil},
		{"pässwörd", 8, nil},                     // 8 code points, 10 bytes
		{"ፊሬአብፊሬአብ", 8, nil},                     // Ge'ez script counts per character
		{"elevenchars", 12, ErrPasswordTooShort}, // Tenant minimum
		{"twelve chars", 12, nil},
		{"seven77", 4, ErrPasswordTooShort}, // never below 8
		{strings.Repeat("a", 257), 8, ErrPasswordTooLong},
		{"bad\xffutf8xx", 8, ErrPasswordTooShort},
	}
	for _, c := range cases {
		if err := CheckPasswordLength(c.pw, c.min); !errors.Is(err, c.want) {
			t.Errorf("CheckPasswordLength(%q, %d) = %v, want %v", c.pw, c.min, err, c.want)
		}
	}
}

func TestLocalBreachList(t *testing.T) {
	for _, pw := range []string{"password", "Password1", "QWERTY123", "iloveyou"} {
		if found, _ := (LocalBreachList{}).Breached(context.Background(), pw); !found {
			t.Errorf("%q not on the list", pw)
		}
	}
	if found, _ := (LocalBreachList{}).Breached(context.Background(), "tef-bunna-arat-kilo"); found {
		t.Error("a random passphrase is on the list")
	}
}

func TestHIBP(t *testing.T) {
	// SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/5BAA6" || r.Header.Get("Add-Padding") != "true" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte("0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n" +
			"1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365\r\n" +
			"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n"))
	}))
	defer srv.Close()
	c := &HIBP{BaseURL: srv.URL + "/", Client: srv.Client()}
	if found, err := c.Breached(context.Background(), "password"); !found || err != nil {
		t.Fatalf("password: %v %v", found, err)
	}

	// Only the prefix is sent; a padding entry (count 0) is not a hit.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(strings.TrimPrefix(r.URL.Path, "/")) != 5 {
			http.Error(w, "more than a prefix", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte("1E4C9B93F3F0682250B6CF8331B7EE68FD8:0\r\n"))
	}))
	defer srv2.Close()
	c2 := &HIBP{BaseURL: srv2.URL + "/", Client: srv2.Client()}
	if found, err := c2.Breached(context.Background(), "password"); found || err != nil {
		t.Fatalf("padding line counted: %v %v", found, err)
	}

	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer down.Close()
	if _, err := (&HIBP{BaseURL: down.URL + "/", Client: down.Client()}).Breached(context.Background(), "x"); err == nil {
		t.Fatal("503 not reported")
	}
}

type failingChecker struct{}

func (failingChecker) Breached(context.Context, string) (bool, error) {
	return false, errors.New("network down")
}

type alwaysBreached struct{}

func (alwaysBreached) Breached(context.Context, string) (bool, error) { return true, nil }

func TestBreachCheckFailsOpen(t *testing.T) {
	ctx := context.Background()
	b := NewBreachCheck(failingChecker{})
	if b.Breached(ctx, "unusual-passphrase-42") {
		t.Error("online failure rejected the password")
	}
	if testutil.ToFloat64(b.errors) != 1 {
		t.Error("online failure not counted")
	}
	// The offline list still applies when the online check fails.
	if !b.Breached(ctx, "password123") {
		t.Error("common password accepted")
	}
	if !NewBreachCheck(alwaysBreached{}).Breached(ctx, "unusual-passphrase-42") {
		t.Error("online hit ignored")
	}
	if NewBreachCheck(nil).Breached(ctx, "unusual-passphrase-42") {
		t.Error("offline-only check rejected an unlisted password")
	}
}
