package iamtest_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/fireab/iam/sdk/go/iammw"
	"github.com/fireab/iam/sdk/go/iamtest"
)

// A service test mints a token and calls a handler wrapped by iammw, in a
// handful of lines.
func ExampleIssuer_Verifier() {
	t := nopT{} // in a real test this is the *testing.T
	iss := iamtest.NewIssuer(t)
	v := iss.Verifier(t, iammw.Config{TenantOf: func(r *http.Request) (string, error) { return r.PathValue("tenant"), nil }})
	mux := http.NewServeMux()
	mux.Handle("POST /t/{tenant}/items", v.Authenticate(v.RequirePermission("inventory:write")(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))))

	req := httptest.NewRequest("POST", "/t/"+iamtest.TenantA+"/items", nil)
	req.Header.Set("Authorization", "Bearer "+iss.Token(iamtest.WithPermissions("inventory:write")))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	fmt.Println(rec.Code)
	// Output: 200
}

// Every kind of bad token a service must refuse, one defect each.
func ExampleMinter_Bad() {
	m := iamtest.NewMinter()
	d := iamtest.AlgHS256PublicKey
	fmt.Println(d, "->", d.Expect().Status, d.Expect().Error)
	fmt.Println(len(m.Bad(d)) > 0, len(iamtest.All()), "defects")
	// Output:
	// alg_hs256_public_key_as_secret -> 401 invalid_token
	// true 45 defects
}

// A receiver of webhooks tests that it refuses a replay under a fresh event ID.
func ExampleBadWebhook() {
	const secret = "whsec_0123456789abcdef"
	_, err := iammw.VerifyWebhook(secret, iamtest.BadWebhook(secret, iamtest.WebhookFreshIDHeader))
	fmt.Println(err)
	// Output: iammw: webhook request is malformed
}
