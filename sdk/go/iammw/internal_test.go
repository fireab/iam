package iammw

import (
	"testing"
	"time"
)

func TestCacheTTL(t *testing.T) {
	for header, want := range map[string]time.Duration{
		"public, max-age=300":      5 * time.Minute,
		"max-age=5":                time.Minute, // never below a minute
		"max-age=0":                time.Minute,
		"max-age=999999":           time.Hour,        // never above an hour
		"Public, Max-Age=900":      15 * time.Minute, // directive names are case-insensitive
		"max-age=1800, public":     30 * time.Minute,
		`max-age="600"`:            10 * time.Minute,
		"":                         5 * time.Minute,
		"no-store":                 5 * time.Minute,
		"max-age=abc":              5 * time.Minute,
		"public":                   5 * time.Minute,
		"s-maxage=10, max-age=900": 15 * time.Minute,
	} {
		if got := cacheTTL(header); got != want {
			t.Errorf("cacheTTL(%q) = %v, want %v", header, got, want)
		}
	}
}

func TestDeduper(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	d := NewDeduper()
	d.clock = func() time.Time { return now }
	if !d.FirstSeen("a", time.Hour) || d.FirstSeen("a", time.Hour) {
		t.Fatal("an ID is new once")
	}
	if !d.FirstSeen("b", time.Hour) {
		t.Fatal("another ID is new")
	}
	now = now.Add(59 * time.Minute)
	if d.FirstSeen("a", time.Hour) {
		t.Fatal("an ID is remembered for its time")
	}
	now = now.Add(2 * time.Minute)
	if !d.FirstSeen("a", time.Hour) {
		t.Fatal("an ID is forgotten after its time")
	}
	d.forget("a")
	if !d.FirstSeen("a", time.Hour) {
		t.Fatal("a forgotten ID is new again")
	}
	// Expired entries are swept, so the map does not grow for ever.
	for i := range 100 {
		d.FirstSeen(string(rune('A'+i)), time.Second)
	}
	now = now.Add(10 * time.Minute)
	d.FirstSeen("trigger", time.Second)
	d.mu.Lock()
	n := len(d.seen)
	d.mu.Unlock()
	if n > 3 {
		t.Errorf("%d entries after the sweep", n)
	}
}
