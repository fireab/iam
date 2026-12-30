package iammw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	minTTL         = time.Minute
	maxTTL         = time.Hour
	defaultTTL     = 5 * time.Minute
	retryNoKeys    = 5 * time.Second // between attempts while the verifier holds no key at all
	rediscoverAge  = time.Hour
	maxFetchedSize = 1 << 20
)

// keySet is the issuer's published keys, fetched through discovery and kept
// in memory (docs/13 §3.1).
type keySet struct {
	cfg *Config

	mu          sync.Mutex
	keys        map[string]jose.JSONWebKey
	fetched     time.Time // last successful JWKS fetch
	lastAttempt time.Time // last fetch attempt, successful or not
	ttl         time.Duration
	static      bool

	jwksURI       string
	introspection string // introspection_endpoint from discovery
	discovered    time.Time
	flight        *flight
}

// flight is one fetch in progress, shared by every caller that needs it.
type flight struct{ done chan struct{} }

func newKeySet(ctx context.Context, cfg *Config) (*keySet, error) {
	k := &keySet{cfg: cfg, keys: map[string]jose.JSONWebKey{}, ttl: defaultTTL}
	if cfg.JWKS != nil {
		k.static = true
		if k.setKeys(cfg.JWKS.Keys) == 0 {
			return nil, fmt.Errorf("%w: Config.JWKS holds no usable signing key", errConfig)
		}
		k.fetched = cfg.Clock()
		return k, nil
	}
	if err := k.fetch(ctx); err != nil {
		if errors.Is(err, errConfig) {
			return nil, err
		}
		// The IAM is not reachable now: start, answer 503 until it is.
		if cfg.Logger != nil {
			cfg.Logger.WarnContext(ctx, "iammw: keys not available yet", "err", err)
		}
	}
	return k, nil
}

// errConfig marks a problem that waiting does not cure.
var errConfig = errors.New("iammw: configuration")

func (k *keySet) ready() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.keys) > 0
}

// lookup returns the key named kid. A key that is not held causes at most
// one refetch per MinRefetchInterval, shared by every request that needs it.
func (k *keySet) lookup(ctx context.Context, kid string) (jose.JSONWebKey, *Error) {
	now := k.cfg.Clock()
	k.mu.Lock()
	key, ok := k.keys[kid]
	stale := !k.static && now.Sub(k.fetched) > k.ttl
	empty := len(k.keys) == 0
	refresh := stale && k.flight == nil && now.Sub(k.lastAttempt) >= k.cfg.MinRefetchInterval
	k.mu.Unlock()

	if ok {
		if refresh {
			go k.refreshAndWait(context.WithoutCancel(ctx), false) // detached from the request; the keys held keep serving meanwhile
		}
		return key, nil
	}
	if k.static {
		return jose.JSONWebKey{}, invalid(ReasonUnknownKey)
	}
	k.refreshAndWait(ctx, empty) // decides for itself whether a fetch is allowed
	k.mu.Lock()
	key, ok = k.keys[kid]
	empty = len(k.keys) == 0
	k.mu.Unlock()
	switch {
	case ok:
		return key, nil
	case empty:
		return jose.JSONWebKey{}, unavailable(ReasonKeysUnavailable)
	default:
		return jose.JSONWebKey{}, invalid(ReasonUnknownKey)
	}
}

// refreshAndWait runs one fetch, or waits for the one in progress, or does
// nothing when the last attempt was too recent. The decision is made under
// the lock, together with the claim of the flight, so a burst of callers
// that all saw "allowed" still makes one fetch per interval.
func (k *keySet) refreshAndWait(ctx context.Context, empty bool) {
	k.mu.Lock()
	if f := k.flight; f != nil {
		k.mu.Unlock()
		select {
		case <-f.done:
		case <-ctx.Done():
		}
		return
	}
	wait := k.cfg.MinRefetchInterval
	if empty && retryNoKeys < wait {
		wait = retryNoKeys
	}
	if k.cfg.Clock().Sub(k.lastAttempt) < wait {
		k.mu.Unlock()
		return
	}
	f := &flight{done: make(chan struct{})}
	k.flight = f
	k.lastAttempt = k.cfg.Clock()
	k.mu.Unlock()

	// The fetch does not belong to the request that happened to start it.
	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	err := k.fetch(fetchCtx)
	if err != nil && k.cfg.Logger != nil {
		k.cfg.Logger.WarnContext(ctx, "iammw: key refetch failed; keeping the keys held", "err", err)
	}
	k.mu.Lock()
	k.flight = nil
	k.mu.Unlock()
	close(f.done)
}

type discoveryDoc struct {
	Issuer        string `json:"issuer"`
	JWKSURI       string `json:"jwks_uri"`
	Introspection string `json:"introspection_endpoint"`
}

// fetch discovers (when needed) and downloads the JWKS. On failure the keys
// already held stay.
func (k *keySet) fetch(ctx context.Context) error {
	k.mu.Lock()
	needDiscovery := k.jwksURI == "" || k.cfg.Clock().Sub(k.discovered) > rediscoverAge
	uri := k.jwksURI
	k.mu.Unlock()

	if needDiscovery {
		doc, err := k.discover(ctx)
		if err != nil {
			return err
		}
		uri = doc.JWKSURI
		k.mu.Lock()
		k.jwksURI, k.introspection, k.discovered = doc.JWKSURI, doc.Introspection, k.cfg.Clock()
		k.mu.Unlock()
	}
	body, header, err := k.get(ctx, uri)
	if err != nil {
		// The jwks_uri may have moved: discover again next time.
		k.mu.Lock()
		k.discovered = time.Time{}
		k.mu.Unlock()
		return err
	}
	// Each key on its own: one of a type this library cannot read must not
	// hide a newly published, usable one.
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return fmt.Errorf("iammw: the JWKS is not valid: %w", err)
	}
	keys := make([]jose.JSONWebKey, 0, len(raw.Keys))
	for _, r := range raw.Keys {
		var key jose.JSONWebKey
		if key.UnmarshalJSON(r) == nil {
			keys = append(keys, key)
		}
	}
	ttl := cacheTTL(header.Get("Cache-Control"))
	k.mu.Lock()
	defer k.mu.Unlock()
	// A published set without a usable key is never a reason to forget the
	// keys held. Keys the IAM no longer publishes are dropped at once: it
	// keeps a retired key in the set until the last token it signed has
	// expired (docs/03 §7), and one it removes for another reason (a
	// compromise) must stop working.
	if n := k.setKeysLocked(keys); n == 0 {
		return errors.New("iammw: the JWKS holds no usable signing key")
	}
	k.fetched, k.ttl = k.cfg.Clock(), ttl
	return nil
}

func (k *keySet) discover(ctx context.Context) (discoveryDoc, error) {
	url := strings.TrimSuffix(k.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	body, _, err := k.get(ctx, url)
	if err != nil {
		return discoveryDoc{}, err
	}
	var doc discoveryDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return discoveryDoc{}, fmt.Errorf("iammw: discovery document is not valid: %w", err)
	}
	if doc.Issuer != k.cfg.Issuer {
		return discoveryDoc{}, fmt.Errorf("%w: discovery names issuer %q, configured %q", errConfig, doc.Issuer, k.cfg.Issuer)
	}
	if err := checkURL("jwks_uri", doc.JWKSURI); err != nil {
		return discoveryDoc{}, fmt.Errorf("%w: %w", errConfig, err)
	}
	if doc.Introspection != "" {
		if err := checkURL("introspection_endpoint", doc.Introspection); err != nil {
			doc.Introspection = ""
		}
	}
	return doc, nil
}

func (k *keySet) get(ctx context.Context, url string) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("iammw: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := k.cfg.HTTPClient.Do(req) // #nosec G107 G704 -- the issuer's own URLs, https or loopback, checked
	if err != nil {
		return nil, nil, fmt.Errorf("iammw: fetching %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("iammw: fetching %s: status %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFetchedSize))
	if err != nil {
		return nil, nil, fmt.Errorf("iammw: reading %s: %w", url, err)
	}
	return body, resp.Header, nil
}

// setKeys replaces the held keys with the usable ones of keys and returns
// how many there are.
func (k *keySet) setKeys(keys []jose.JSONWebKey) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.setKeysLocked(keys)
}

func (k *keySet) setKeysLocked(keys []jose.JSONWebKey) int {
	next := make(map[string]jose.JSONWebKey, len(keys))
	for _, key := range keys {
		// Only public signing keys with a kid: never a private key a
		// misconfigured issuer published, and no key without a name.
		if key.KeyID != "" && key.IsPublic() && key.Valid() && (key.Use == "" || key.Use == "sig") {
			next[key.KeyID] = key
		}
	}
	if len(next) > 0 {
		k.keys = next
	}
	return len(next)
}

// cacheTTL reads max-age from Cache-Control, within [1 min, 1 h]; without
// one, five minutes.
func cacheTTL(header string) time.Duration {
	for _, d := range strings.Split(header, ",") {
		d = strings.ToLower(strings.TrimSpace(d))
		if v, ok := strings.CutPrefix(d, "max-age="); ok {
			if secs, err := strconv.Atoi(strings.Trim(v, `"`)); err == nil {
				return min(max(time.Duration(secs)*time.Second, minTTL), maxTTL)
			}
		}
	}
	return defaultTTL
}

// introspectionEndpoint is the endpoint from discovery, "" when static.
func (k *keySet) introspectionEndpoint() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.introspection
}
