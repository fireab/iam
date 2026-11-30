package oidcprovider

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/go-jose/go-jose/v4"

	"github.com/fireab/iam/internal/token"
)

// accessTokenType wraps the token endpoint so access tokens carry the RFC
// 9068 header typ: at+jwt (docs/03 §7), and every token response is sent
// with Cache-Control: no-store (RFC 6749 §5.1), which the library omits. zitadel/oidc signs every JWT with
// typ: JWT and offers no option; resource servers need the distinct type to
// refuse an ID token presented as an access token. The wrapper verifies the
// library's access token with our own key and signs the same payload again
// through our Signer with the right typ. Everything else in the response is
// passed through unchanged.
func (p *Provider) accessTokenType(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &recorder{header: http.Header{}, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		body := rec.body.Bytes()
		if rec.status == http.StatusOK {
			if fixed, err := p.retype(r, body); err != nil {
				slog.ErrorContext(r.Context(), "access token retype failed", "err", err)
				rec.header = http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}}
				rec.status, body = http.StatusInternalServerError, []byte(`{"error":"server_error"}`)
			} else {
				body = fixed
			}
		}
		for k, v := range rec.header {
			w.Header()[k] = v
		}
		w.Header().Del("Content-Length")
		// RFC 6749 §5.1: token responses must not be cached.
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.WriteHeader(rec.status)
		_, _ = w.Write(body) // #nosec G705 -- the library's own JSON token response (application/json, nosniff), passed through or rewritten by us
	})
}

// retype replaces access_token in a token response with the at+jwt form.
func (p *Provider) retype(r *http.Request, body []byte) ([]byte, error) {
	var resp map[string]json.RawMessage
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	var at string
	if raw, ok := resp["access_token"]; !ok || json.Unmarshal(raw, &at) != nil || at == "" {
		return body, nil
	}
	jws, err := jose.ParseSignedCompact(at, []jose.SignatureAlgorithm{p.storage.signer.Algorithm()})
	if err != nil {
		return nil, err
	}
	pub := p.storage.signer.PublicKey()
	payload, err := jws.Verify(&pub)
	if err != nil {
		return nil, err
	}
	retyped, err := token.SignWithType(r.Context(), p.storage.signer, token.TypeAccessToken, payload)
	if err != nil {
		return nil, err
	}
	resp["access_token"], _ = json.Marshal(retyped)
	return json.Marshal(resp)
}

// recorder buffers a response so it can be rewritten.
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header         { return r.header }
func (r *recorder) WriteHeader(status int)      { r.status = status }
func (r *recorder) Write(b []byte) (int, error) { return r.body.Write(b) }
