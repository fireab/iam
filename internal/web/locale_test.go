package web_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/fireab/iam/internal/locale"
	"github.com/fireab/iam/internal/web"
)

// notWords are what a template may show as it is: names of the protocols and
// of the API, examples of what to type, and the languages in themselves.
var notWords = []string{
	"CSV", "JSON", "URL", "English", "access token", "ID token", "userinfo", "kid", "none",
	"client_id", "client_secret", "private_key_jwt", "client_secret_basic", "client_secret_post",
	"acc_… cli_…", "acc_…", "ten_…", "https://", "#1F6FEB", "region:Oromia", "orders:read", "membership.created", "tenant.suspended",
}

var (
	templateCode  = regexp.MustCompile(`(?s)\{\{.*?\}\}`)
	shownAttr     = regexp.MustCompile(`\b(?:title|placeholder|aria-label|alt|label)="([^"]*)"`)
	textOutside   = regexp.MustCompile(`>([^<>]*)<`)
	twoLetters    = regexp.MustCompile(`\pL{2}`)
	textID        = regexp.MustCompile(`"((?:login|logout|invite|account|activity|platform|console)\.[a-z0-9_.]*[a-z0-9])"`)
	templateTextT = regexp.MustCompile(`\.T\.([a-z_]+)`)
)

// hardCoded are the words in a template that are in no language file.
func hardCoded(source string) []string {
	plain := templateCode.ReplaceAllString(source, "\x00")
	var out []string
	for _, re := range []*regexp.Regexp{shownAttr, textOutside} {
		for _, m := range re.FindAllStringSubmatch(plain, -1) {
			for _, part := range strings.Split(m[1], "\x00") {
				if part = strings.TrimSpace(part); twoLetters.MatchString(part) && part != "አማርኛ" && !slices.Contains(notWords, part) {
					out = append(out, part)
				}
			}
		}
	}
	return out
}

func sources(t *testing.T, patterns ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, p := range patterns {
		files, _ := filepath.Glob(p)
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			out[f] = string(raw)
		}
	}
	if len(out) == 0 {
		t.Fatal("no sources")
	}
	return out
}

// TestNoHardCodedText: every word of a page comes from the language files.
func TestNoHardCodedText(t *testing.T) {
	for f, source := range sources(t, "templates/*.html") {
		for _, words := range hardCoded(source) {
			t.Errorf("%s: %q is not in the language files", f, words)
		}
	}
	for source, n := range map[string]int{
		`<p>{{.T.a}}</p>`: 0, `<p>Hello {{.Name}}</p>`: 1, `<input placeholder="Your name">`: 1, `<p>{{if .A}}Yes{{else}}{{.M "b"}}{{end}}</p>`: 1,
	} {
		if got := hardCoded(source); len(got) != n {
			t.Errorf("%s: %q", source, got)
		}
	}
}

// TestEveryTextExists, in every language, that the code or a template names.
func TestEveryTextExists(t *testing.T) {
	texts := map[string]map[string]string{}
	for _, l := range locale.All {
		raw, err := os.ReadFile("locales/active." + l + ".json")
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]string{}
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		texts[l] = m
	}
	check := func(f, id string) {
		if slices.Contains([]string{"login.succeeded", "login.failed", "login.reauthenticated"}, id) {
			return // audit actions
		}
		for l, m := range texts {
			if m[id] == "" {
				t.Errorf("%s: %s has no text in %s", f, id, l)
			}
		}
	}
	for f, source := range sources(t, "*.go", "templates/*.html") {
		for _, m := range textID.FindAllStringSubmatch(source, -1) {
			check(f, m[1])
		}
		if strings.HasPrefix(f, "templates/") {
			for _, m := range templateTextT.FindAllStringSubmatch(source, -1) {
				if web.TemplateTexts()[m[1]] == "" {
					t.Errorf("%s: .T.%s is not a text", f, m[1])
				}
			}
		}
	}
	for _, id := range web.TemplateTexts() {
		check("i18n.go", id)
	}
}

// TestLanguageOrder: the Account's own language once it is signed in, then
// ui_locales, the browser's, the Tenant's default, and English.
func TestLanguageOrder(t *testing.T) {
	se := newStepUpEnv(t)
	tenantSpeaks := func(lang string) {
		se.setPolicy(t, se.beta.ID, `{"identifiers": {"required": ["phone"]}, "branding": {"default_locale": "`+lang+`"}}`)
	}
	asks := func(browser string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("Accept-Language", browser) }
	}
	for _, tc := range []struct{ name, account, ui, browser, tenant, want string }{
		{"nothing known", "", "", "", "en", "en"},
		{"Tenant", "", "", "", "am", "am"},
		{"Tenant with a region", "", "", "", "am-ET", "am"},
		{"Tenant after a browser we have no texts for", "", "", "ti,fr;q=0.8", "am", "am"},
		{"Tenant without texts", "", "", "", "fr", "en"},
		{"browser over Tenant", "", "", "fr,en-US;q=0.9", "am", "en"},
		{"Client over browser", "", "am", "en", "en", "am"},
		{"Account over Client", "en", "am", "am", "am", "en"},
		{"Account in Amharic", "am", "en", "en", "en", "am"},
	} {
		tenantSpeaks(tc.tenant)
		se.exec(t, `UPDATE accounts SET locale = $2 WHERE id = $1`, se.acct.ID, tc.account)
		b := se.browser(t)
		q := url.Values{}
		if tc.ui != "" {
			q.Set("ui_locales", tc.ui)
		}
		id, _ := se.enter(t, b, "beta", q)
		page := b.do(t, "GET", "/login/stepup?authRequest="+url.QueryEscape(id), nil, asks(tc.browser))
		if page.status != http.StatusOK || !strings.Contains(page.body, `<html lang="`+tc.want+`">`) {
			t.Errorf("%s: %d, not in %s\n%.200s", tc.name, page.status, tc.want, page.body)
		}
	}
}

// TestLanguageHidesAccount: before the password, the page of an Account that
// chose a language is in the same one as the page of nobody.
func TestLanguageHidesAccount(t *testing.T) {
	e := newEnv(t, fastArgon2)
	e.exec(t, `UPDATE accounts SET locale = 'am' WHERE id = $1`, e.acct.ID)
	b := e.browser(t)
	id := b.start(t, nil)
	for _, who := range []string{userEmail, "nobody@example.com"} {
		if r := b.toPassword(t, id, who); !strings.Contains(r.body, `<html lang="en">`) {
			t.Errorf("%s: %.200s", who, r.body)
		}
	}
}
