package oidcprovider

import (
	"errors"
	"testing"

	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func TestCheckBaseline(t *testing.T) {
	if err := checkBaseline(sampleRequest()); err != nil {
		t.Fatalf("valid request: %v", err)
	}
	cases := map[string]struct {
		mutate func(*oidc.AuthRequest)
		want   string
	}{
		"implicit":        {func(r *oidc.AuthRequest) { r.ResponseType = oidc.ResponseTypeIDTokenOnly }, "unsupported_response_type"},
		"token":           {func(r *oidc.AuthRequest) { r.ResponseType = "token" }, "unsupported_response_type"},
		"hybrid":          {func(r *oidc.AuthRequest) { r.ResponseType = "code id_token" }, "unsupported_response_type"},
		"no PKCE":         {func(r *oidc.AuthRequest) { r.CodeChallenge, r.CodeChallengeMethod = "", "" }, "invalid_request"},
		"plain PKCE":      {func(r *oidc.AuthRequest) { r.CodeChallengeMethod = oidc.CodeChallengeMethodPlain }, "invalid_request"},
		"method omitted":  {func(r *oidc.AuthRequest) { r.CodeChallengeMethod = "" }, "invalid_request"},
		"no state":        {func(r *oidc.AuthRequest) { r.State = "" }, "invalid_request"},
		"openid no nonce": {func(r *oidc.AuthRequest) { r.Nonce = "" }, "invalid_request"},
		"fragment mode":   {func(r *oidc.AuthRequest) { r.ResponseMode = oidc.ResponseModeFragment }, "invalid_request"},
	}
	for name, c := range cases {
		r := sampleRequest()
		c.mutate(r)
		var oe *oidc.Error
		if err := checkBaseline(r); !errors.As(err, &oe) || string(oe.ErrorType) != c.want {
			t.Errorf("%s: %v, want %s", name, err, c.want)
		}
	}
	// Without openid (plain OAuth) a nonce is not required.
	r := sampleRequest()
	r.Scopes, r.Nonce = oidc.SpaceDelimitedArray{"email"}, ""
	if err := checkBaseline(r); err != nil {
		t.Errorf("OAuth request without nonce: %v", err)
	}
}
