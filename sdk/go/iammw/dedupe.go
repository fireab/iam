package iammw

import (
	"sync"
	"time"
)

// Deduper remembers IDs for a while, so a repeat can be recognised: the
// event IDs of webhooks (delivery is at least once, docs/13 §9) and the jti
// of logout tokens (§8.2). This one lives in memory: with several instances,
// use a shared store behind the same two lines (a unique-key insert).
type Deduper struct {
	mu    sync.Mutex
	seen  map[string]time.Time
	clock func() time.Time
	next  time.Time // when to sweep expired entries
}

// NewDeduper returns an in-memory Deduper.
func NewDeduper() *Deduper {
	return &Deduper{seen: map[string]time.Time{}, clock: time.Now}
}

// FirstSeen records id for ttl and reports whether this is the first time
// it is seen within that period.
func (d *Deduper) FirstSeen(id string, ttl time.Duration) bool {
	now := d.clock()
	d.mu.Lock()
	defer d.mu.Unlock()
	if now.After(d.next) {
		for k, until := range d.seen {
			if now.After(until) {
				delete(d.seen, k)
			}
		}
		d.next = now.Add(time.Minute)
	}
	if until, ok := d.seen[id]; ok && now.Before(until) {
		return false
	}
	d.seen[id] = now.Add(ttl)
	return true
}

// forget lets an ID be seen as new again: a handler whose work failed must
// be able to run again when the IAM retries.
func (d *Deduper) forget(id string) {
	d.mu.Lock()
	delete(d.seen, id)
	d.mu.Unlock()
}
