package oidcprovider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/go-jose/go-jose/v4"

	"github.com/fireab/iam/internal/token"
)

// accessTokenType wraps the token endpoint so access tokens carry the RFC
// 9068 header typ: at+jwt (docs/03 §7), and every token response is sent
// with Cache-Control: no-store (RFC 6749 §5.1), which the library omits.
// It also passes the request's IP and user agent to the storage for audit.
//
// Re-signing changes the access token, so the ID token's at_hash (computed
// by the library over its own access token) is recomputed and the ID token
// signed again too (without the library's stray client_id claim). zitadel/oidc signs every JWT with
// typ: JWT and offers no option; resource servers need the distinct type to
// refuse an ID token presented as an access token. The wrapper verifies the
// library's access token with our own key and signs the same payload again
// through our Signer with the right typ. Everything else in the response is
// passed through unchanged.
func (p *Provider) accessTokenType(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &recorder{header: http.Header{}, status: http.StatusOK}
		r = withRequestActor(r)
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
	payload, err := p.verifyOwn(r.Context(), at)
	if err != nil {
		return nil, err
	}
	retyped, err := token.SignWithType(r.Context(), p.storage.signer, token.TypeAccessToken, payload)
	if err != nil {
		return nil, err
	}
	resp["access_token"], _ = json.Marshal(retyped)

	var idt string
	if raw, ok := resp["id_token"]; ok && json.Unmarshal(raw, &idt) == nil && idt != "" {
		idPayload, err := p.verifyOwn(r.Context(), idt)
		if err != nil {
			return nil, err
		}
		var claims map[string]json.RawMessage // values stay as they are
		if err := json.Unmarshal(idPayload, &claims); err != nil {
			return nil, err
		}
		if claims["at_hash"], err = json.Marshal(token.AccessTokenHash(retyped)); err != nil {
			return nil, err
		}
		// zitadel/oidc v3.53.0 puts client_id into ID tokens, where no
		// specification defines it (azp names the Client); fixed upstream
		// in later releases (zitadel/oidc#1020).
		delete(claims, "client_id")
		idPayload, err = json.Marshal(claims)
		if err != nil {
			return nil, err
		}
		resigned, err := token.SignWithType(r.Context(), p.storage.signer, token.TypeJWT, idPayload)
		if err != nil {
			return nil, err
		}
		resp["id_token"], _ = json.Marshal(resigned)
	}
	return json.Marshal(resp)
}

// verifyOwn checks that a token in the library's response was signed by one of
// our published keys (the active one can change meanwhile) and returns its
// payload.
func (p *Provider) verifyOwn(ctx context.Context, compact string) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(compact, []jose.SignatureAlgorithm{p.storage.signer.Algorithm()})
	if err != nil {
		return nil, err
	}
	set, err := p.storage.keys(ctx)
	if err != nil {
		return nil, err
	}
	keys := set.Key(jws.Signatures[0].Header.KeyID)
	if len(keys) != 1 {
		return nil, errors.New("oidcprovider: token signed with an unknown key")
	}
	return jws.Verify(&keys[0])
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
