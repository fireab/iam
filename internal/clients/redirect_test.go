package clients

import "testing"

func TestValidateRedirectURI(t *testing.T) {
	ok := []struct {
		uri string
		dev bool
	}{
		{"https://app.example.com/callback", false},
		{"https://app.example.com:8443/cb?x=1", false},
		{"http://localhost:3000/callback", true},
		{"http://127.0.0.1/cb", true},
		{"http://[::1]:8080/cb", true},
	}
	for _, c := range ok {
		if err := ValidateRedirectURI(c.uri, c.dev); err != nil {
			t.Errorf("%q (dev=%v): %v", c.uri, c.dev, err)
		}
	}
	bad := []struct {
		uri string
		dev bool
	}{
		{"http://localhost:3000/callback", false}, // http only for dev Clients
		{"http://app.example.com/cb", true},       // http only on loopback
		{"http://127.0.0.2/cb", true},
		{"http://localhost.example.com/cb", true},
		{"https://app.example.com/cb#frag", false},
		{"https://app.example.com/cb#", false},
		{"https://user:pw@app.example.com/cb", false},
		{"/callback", false},
		{"app.example.com/cb", false},
		{"javascript:alert(1)", false},
		{"com.example.app:/cb", false},
		{"https:///cb", false},
		{"", false},
		{"https://app.example.com/c b", false},
	}
	for _, c := range bad {
		if err := ValidateRedirectURI(c.uri, c.dev); err == nil {
			t.Errorf("%q (dev=%v) accepted", c.uri, c.dev)
		}
	}
}

func TestRedirectURIExactMatch(t *testing.T) {
	c := &Client{
		RedirectURIs:           []string{"https://app.example.com/callback"},
		PostLogoutRedirectURIs: []string{"https://app.example.com/"},
	}
	if !c.RedirectURIAllowed("https://app.example.com/callback") {
		t.Fatal("registered URI rejected")
	}
	for _, u := range []string{
		"https://app.example.com/callbacK",       // one character
		"https://app.example.com/callback/",      // trailing slash
		"https://app.example.com/callback?x=1",   // query
		"https://app.example.com:443/callback",   // explicit default port
		"https://APP.example.com/callback",       // host case
		"https://app.example.com/callback#",      // empty fragment
		"https://app.example.com/callback/../cb", // path tricks
		"http://app.example.com/callback",        // scheme
	} {
		if c.RedirectURIAllowed(u) {
			t.Errorf("%q matched", u)
		}
	}
	if !c.PostLogoutRedirectURIAllowed("https://app.example.com/") || c.PostLogoutRedirectURIAllowed("https://app.example.com") {
		t.Error("post-logout redirect URIs must match exactly")
	}
}
