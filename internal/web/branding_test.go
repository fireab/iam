package web_test

import (
	"bytes"
	"encoding/json"
	"image"
	_ "image/png"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/web"
)

// brandIt gives a Tenant a look and returns its logo's path.
func (a configAPI) brandIt(t *testing.T, tenantID uuid.UUID, name, colours string) string {
	t.Helper()
	var asset struct{ ID string }
	_ = json.Unmarshal([]byte(a.want(t, 201, "", "POST", "/assets", pngOf(t, 4, 4, false), "Content-Type", "image/png").body), &asset)
	n, _ := json.Marshal(name)
	a.want(t, 200, "", "PUT", "/branding", `{"display_name":`+string(n)+`,"logo_asset_id":"`+asset.ID+`"`+colours+`}`, "If-Match", a.want(t, 200, "", "GET", "/branding", "").etag)
	return "/login/logo/" + tenantID.String() + "/" + asset.ID
}

// TestBrandingOnLoginPages: a login at a Tenant Client looks like its Tenant
// on every page, and nothing of the Tenant's is ever markup.
func TestBrandingOnLoginPages(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	b := e.browser(t)
	id := b.start(t, nil)
	if r := b.do(t, "GET", web.LoginPath+"?authRequest="+id, nil, nil); !strings.Contains(r.body, `<p class="brand"><span>Login</span></p>`) || strings.Contains(r.body, "/login/brand/") {
		t.Errorf("without a branding:\n%s", r.body)
	}
	const evil = `Acme <script>alert(1)</script>`
	logo := a.brandIt(t, e.tenantID, evil, `,"primary_color":"#1F7A4D","accent_color":"#8A1538"`)
	const style = "/login/brand/8a1538-1f7a4d.css"
	branded := func(name, page string) {
		t.Helper()
		for _, want := range []string{`href="` + style + `"`, `src="` + logo + `"`, "Acme &lt;script&gt;"} {
			if !strings.Contains(page, want) {
				t.Errorf("%s has no %s\n%s", name, want, page)
			}
		}
		if inlineScriptRe.MatchString(page) || strings.Contains(page, "<style") || strings.Contains(page, "style=") {
			t.Errorf("%s has something inline\n%s", name, page)
		}
	}
	branded("identifier", b.do(t, "GET", web.LoginPath+"?authRequest="+id, nil, nil).body)
	branded("password", b.toPassword(t, id, userEmail).body)
	branded("wrong password", b.submitPassword(t, id, b.toPassword(t, id, userEmail), userEmail, "wrong wrong").body)
	r, _ := b.askReset(t, id, userEmail)
	branded("reset", r.body)

	// The image and the colours.
	r = b.do(t, "GET", logo, nil, nil)
	if _, kind, err := image.Decode(strings.NewReader(r.body)); r.status != 200 || err != nil || kind != "png" || r.header.Get("Content-Type") != "image/png" ||
		r.header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(r.header.Get("Cache-Control"), "immutable") {
		t.Errorf("logo = %d %v %v", r.status, r.header, err)
	}
	r = b.do(t, "GET", style, nil, nil)
	if r.status != 200 || !strings.HasPrefix(r.header.Get("Content-Type"), "text/css") || !strings.Contains(r.body, "--accent: #8a1538; --button: #1f7a4d;") {
		t.Errorf("style = %d %s", r.status, r.body)
	}
	other, _ := e.newTenant(t, "other")
	ref := logo[strings.LastIndex(logo, "/")+1:]
	for _, path := range []string{
		"/login/logo/" + other.String() + "/" + ref, "/login/logo/x/" + ref, "/login/logo/" + e.tenantID.String() + "/ast_" + uuid.NewString(), "/login/logo/" + e.tenantID.String() + "/x",
		"/login/brand/red-1f7a4d.css", "/login/brand/8a1538.css", "/login/brand/8a1538-1f7a4d%7D.css", "/login/brand/x8a1538-1f7a4d.css",
	} {
		if r := b.do(t, "GET", path, nil, nil); r.status != 404 {
			t.Errorf("%s = %d", path, r.status)
		}
	}
}

// TestBrandingAfterSignIn: Step-up, Consent and Invitations.
func TestBrandingAfterSignIn(t *testing.T) {
	e := newEnv(t, fastArgon2)
	logo := e.configAPI(t, e.tenantID).brandIt(t, e.tenantID, "Acme", "")
	branded := func(name, page string) {
		t.Helper()
		if !strings.Contains(page, `<img class="logo" src="`+logo+`" alt=""><span>Acme</span>`) {
			t.Errorf("%s:\n%s", name, page)
		}
	}
	e.thirdParty(t, "openid", "email")
	b := e.browser(t)
	_, loc := b.enterAt(t, nil)
	page := b.consentPage(t, loc, "openid", "email")
	branded("consent", page.body)
	if !strings.Contains(page.body, "your account in Login") {
		t.Error("consent does not name the Tenant by its own name")
	}

	inv := e.inviteAPI(t, e.tenantID)
	logo = e.configAPI(t, e.tenantID).brandIt(t, e.tenantID, "Acme", "") // inviteAPI replaced the Policy
	inv.create(t, byEmail("new@example.com", ""))
	link := e.link(t, "new@example.com")
	b = e.browser(t)
	branded("invitation", b.opened(t, link))
	branded("declined", b.invite(t, link, "/answer", answer("decline")).body)

	se := newStepUpEnv(t)
	logo = se.configAPI(t, se.beta.ID).brandIt(t, se.beta.ID, "Acme", "")
	se.setPolicy(t, se.beta.ID, `{"mfa": {"required": "any"}, "branding": {"display_name": "Acme", "logo_asset_id": "`+logo[strings.LastIndex(logo, "/")+1:]+`"}}`)
	b = se.browser(t)
	id, _ := se.enter(t, b, "beta", nil)
	step, _ := b.stepPage(t, id)
	branded("step-up", step.body)
}

// TestBrandingBeforeTheTenantIsKnown: a Platform Client's login shows no
// Tenant, not even the one asked for; the chooser shows each one's logo
// beside its own name.
func TestBrandingBeforeTheTenantIsKnown(t *testing.T) {
	ce := newChooserEnv(t)
	logo := ce.configAPI(t, ce.beta.ID).brandIt(t, ce.beta.ID, "Login", "")
	b := ce.browser(t)
	id := b.start(t, url.Values{"tenant": {"beta"}})
	if r := b.do(t, "GET", web.LoginPath+"?authRequest="+id, nil, nil); strings.Contains(r.body, `class="brand"`) || strings.Contains(r.body, "logo") {
		t.Errorf("the login page tells of the Tenant:\n%s", r.body)
	}
	id, _ = b.passwordLogin(t, nil)
	r := b.do(t, "GET", "/login/tenant?authRequest="+url.QueryEscape(id), nil, nil)
	if !strings.Contains(r.body, `<img class="logo" src="`+logo+`" alt="">Beta<`) || strings.Contains(r.body, `class="brand"`) {
		t.Errorf("chooser:\n%s", r.body)
	}
}

// TestTemplatePreviewAndTest: a text can be tried out, but only on a Tenant
// Admin.
func TestTemplatePreviewAndTest(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	a.want(t, 200, "", "PUT", "/branding", `{"display_name":"Acme"}`, "If-Match", a.want(t, 200, "", "GET", "/branding", "").etag)
	const mail, sms = "/templates/invitation/email/en", "/templates/invitation/sms/en"
	got := a.want(t, 200, "", "POST", mail+"/preview", `{"subject":"Join {{.Tenant}}","body":"<b>{{.URL}}"}`).body
	if !strings.Contains(got, `"subject":"Join Acme"`) || strings.Contains(got, "{{") {
		t.Errorf("preview: %s", got)
	}
	if got := a.want(t, 200, "", "POST", sms+"/preview", `{"body":"{{.URL}}"}`).body; !strings.Contains(got, `"subject":null`) {
		t.Errorf("SMS preview: %s", got)
	}
	a.want(t, 422, "template_invalid", "POST", mail+"/preview", `{"subject":"S","body":"no link"}`)
	a.want(t, 422, "template_invalid", "POST", mail+"/preview", `{"subject":"S","body":"{{.URL}}{{.Password}}"}`)
	a.want(t, 404, "not_found", "POST", "/templates/nope/email/en/preview", `{"subject":"S","body":"x"}`)
	if n := e.count(t, `SELECT count(*) FROM notification_templates`); n != 0 {
		t.Errorf("a preview saved %d texts", n)
	}

	// Kinds whose text is always the platform's.
	for _, k := range []string{"reset", "notice.password_reset", "notice.tenant.suspended"} {
		a.want(t, 404, "not_found", "GET", "/templates/"+k+"/sms/en", "")
		a.want(t, 404, "not_found", "PUT", "/templates/"+k+"/sms/en", `{"body":"x"}`, "If-Match", `"0"`)
	}
	// Too long only with the Tenant's own long name.
	policyTag := a.want(t, 200, "", "GET", "/branding", "").etag
	policyTag = a.want(t, 200, "", "PUT", "/branding", `{"display_name":"`+strings.Repeat("n", 100)+`"}`, "If-Match", policyTag).etag
	long := `{"body":"{{.Tenant}}{{.URL}}` + strings.Repeat("x", 200) + `"}`
	a.want(t, 422, "template_invalid", "POST", sms+"/preview", long)
	a.want(t, 422, "template_invalid", "PUT", sms, long, "If-Match", `"0"`)
	a.want(t, 200, "", "PUT", "/branding", `{"display_name":"Acme"}`, "If-Match", policyTag)

	member := e.memberID(t, e.tenantID, e.acct.ID)
	body := `{"member_id":"` + member + `"}`
	a.refused(t, "validation_failed", "/member_id", "POST", mail+"/test", body) // only a Member
	e.exec(t, `UPDATE memberships SET tenant_admin = true`)
	other, foreign := e.newTenant(t, "other")
	e.exec(t, `UPDATE memberships SET tenant_admin = true WHERE tenant_id = $1`, other)
	for _, m := range []string{foreign, "mem_" + uuid.NewString()} {
		a.refused(t, "validation_failed", "/member_id", "POST", mail+"/test", `{"member_id":"`+m+`"}`)
	}
	a.want(t, 409, "cannot_send", "POST", sms+"/test", body) // no phone
	if len(e.sentEmails()) != 0 || e.audited(t, e.tenantID, "template.tested") != 0 {
		t.Fatal("a refused test was sent")
	}
	e.exec(t, `UPDATE account_identifiers SET verified_at = NULL WHERE account_id = $1`, e.acct.ID)
	a.want(t, 409, "cannot_send", "POST", mail+"/test", body)
	e.exec(t, `UPDATE account_identifiers SET verified_at = now() WHERE account_id = $1`, e.acct.ID)
	a.want(t, 200, "", "PUT", mail, `{"subject":"Join {{.Tenant}}","body":"Ours {{.URL}}"}`, "If-Match", `"0"`)
	a.want(t, 204, "", "POST", mail+"/test", body)
	sent := e.sentEmails()
	if len(sent) != 1 || !strings.HasPrefix(sent[0], userEmail+"\n[Test] Join Acme\nOurs ") {
		t.Errorf("sent %q", sent)
	}
	a.want(t, 409, "cannot_send", "POST", sms+"/test", body) // no phone
	e.addPhone(t, e.acct.ID, userPhone)
	a.want(t, 204, "", "POST", sms+"/test", body)
	if len(e.out.sms) != 1 || !strings.HasPrefix(e.out.sms[0].Text, "[Test] ") || !strings.Contains(e.out.sms[0].Text, "Acme") {
		t.Errorf("SMS %+v", e.out.sms)
	}
	if n := e.audited(t, e.tenantID, "template.tested"); n != 2 {
		t.Errorf("%d tests audited, want 2", n)
	}
	e.exec(t, `UPDATE memberships SET status = 'suspended' WHERE tenant_id = $1`, e.tenantID)
	a.refused(t, "validation_failed", "/member_id", "POST", mail+"/test", body)
}

// sendLook posts the branding form with a file.
func (b *browser) sendLook(t *testing.T, etag, file string, pairs ...string) response {
	t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	fields := append([]string{"csrf", csrfOf(t, b.do(t, "GET", tenantHome+"/audit", nil, nil).body), "form", "branding", "etag", etag}, pairs...)
	for i := 0; i < len(fields); i += 2 {
		_ = w.WriteField(fields[i], fields[i+1])
	}
	f, _ := w.CreateFormFile("logo", "logo.png")
	_, _ = f.Write([]byte(file))
	_ = w.Close()
	req, _ := http.NewRequest("POST", b.e.srv.URL+tenantHome+"/branding", &body)
	return b.do(t, "POST", tenantHome+"/branding", url.Values{}, func(r *http.Request) {
		r.Body, r.ContentLength, r.GetBody = req.Body, req.ContentLength, req.GetBody
		r.Header.Set("Content-Type", w.FormDataContentType())
	})
}

// TestTenantConsoleBranding: the look and the texts, as a Tenant Admin
// changes them.
func TestTenantConsoleBranding(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.tenantAdmin(t)
	page, saved := tenantHome+"/branding", tenantHome+"/branding?done=saved"
	e.exec(t, `UPDATE tenant_policies SET policy = jsonb_set(policy, '{branding}', '{"default_locale":"en-US"}') WHERE tenant_id = $1`, e.tenantID)
	if r := b.do(t, "GET", page, nil, nil); !strings.Contains(r.body, `<option value="en-US" selected>en-US</option>`) {
		t.Errorf("a language set with the API:\n%s", r.body)
	}
	first := b.etag(t, "/branding")
	b.goes(t, b.sendLook(t, first, pngOf(t, 8, 8, false), "display_name", "Acme", "primary_color", "#1F7A4D", "default_locale", "en"), saved, `<option value="en" selected>`)
	r := b.do(t, "GET", page, nil, nil)
	logo := regexp.MustCompile(`/login/logo/[0-9a-f-]+/ast_[0-9a-f-]+`).FindString(r.body)
	if logo == "" || b.do(t, "GET", logo, nil, nil).status != 200 {
		t.Fatalf("no logo:\n%s", r.body)
	}
	if inlineScriptRe.MatchString(r.body) || strings.Contains(r.body, "style=") {
		t.Error("something inline")
	}

	// Refused: the page says why, and keeps what was typed.
	for _, c := range []struct{ name, file, colour, says string }{
		{"a light colour", "", "#FFD400", "Main colour (buttons): is too light"},
		{"no colour", "", "red;}", "Main colour (buttons): must be a colour like #1F7A4D."},
		{"SVG", `<svg xmlns="http://www.w3.org/2000/svg"/>`, "#1F7A4D", "The logo must be a PNG or JPEG"},
		{"256 KB", strings.Repeat("x", 300<<10), "#1F7A4D", "The logo must be a PNG or JPEG"},
		{"huge", strings.Repeat("x", 600<<10), "#1F7A4D", "The logo must be a PNG or JPEG"},
	} {
		r := b.sendLook(t, b.etag(t, "/branding"), c.file, "display_name", "Other name", "primary_color", c.colour)
		if r.status != 422 || !strings.Contains(r.body, c.says) || (c.name != "huge" && !strings.Contains(r.body, `value="Other name"`)) {
			t.Errorf("%s = %d\n%s", c.name, r.status, r.body)
		}
	}
	images := e.count(t, `SELECT count(*) FROM assets`)
	if r := b.sendLook(t, b.etag(t, "/branding"), pngOf(t, 8, 8, false), "primary_color", "#FFD400"); r.status != 422 || e.count(t, `SELECT count(*) FROM assets`) != images {
		t.Errorf("a logo with a bad colour = %d, or it was kept", r.status)
	}
	if r := b.sendLook(t, first, pngOf(t, 8, 8, false), "display_name", "Late"); r.status != 422 || e.count(t, `SELECT count(*) FROM assets`) != images {
		t.Errorf("an old page = %d", r.status)
	}
	// Without a file the logo stays, until the box is ticked.
	b.goes(t, b.change(t, "/branding", "etag", b.etag(t, "/branding"), "display_name", "Acme 2"), saved, logo)
	b.goes(t, b.change(t, "/branding", "etag", b.etag(t, "/branding"), "display_name", "Acme 3", "remove_logo", "1"), saved, "Acme 3")
	if r := b.do(t, "GET", page, nil, nil); strings.Contains(r.body, "/login/logo/") {
		t.Error("the logo is still there")
	}

	// Texts.
	const msg = "/branding/messages/invitation/email/en"
	r = b.do(t, "GET", tenantHome+msg, nil, nil)
	if r.status != 200 || !strings.Contains(r.body, "This is the standard text") || !strings.Contains(r.body, "{{.URL}}") {
		t.Fatalf("message = %d\n%s", r.status, r.body)
	}
	tag := b.etagOf(t, r)
	r = b.change(t, msg, "etag", tag, "subject", "Hi", "body", "At {{.Tenant}}: <i>{{.URL}}", "preview", "1")
	if r.status != 200 || !strings.Contains(r.body, "At Acme 3: &lt;i&gt;") || !strings.Contains(r.body, "At {{.Tenant}}: ") || e.did(t, "template.updated") != 0 {
		t.Errorf("preview = %d\n%s", r.status, r.body)
	}
	if r = b.change(t, msg, "form", "message", "etag", tag, "subject", "Hi", "body", "no link"); r.status != 422 || !strings.Contains(r.body, "This text cannot be sent") || !strings.Contains(r.body, "no link") {
		t.Errorf("bad text = %d\n%s", r.status, r.body)
	}
	if r = b.change(t, msg, "form", "message", "etag", tag, "subject", "ሀ", "body", "{{.URL}}"+strings.Repeat("ሀ", 9900), "preview", "1"); r.status != 200 {
		t.Errorf("a long Amharic text = %d", r.status)
	}
	b.goes(t, b.change(t, msg, "etag", tag, "subject", "Hi", "body", "Ours {{.URL}}"), tenantHome+msg+"?done=saved", "This is your own text")
	before := len(e.sentEmails())
	b.goes(t, b.change(t, msg+"/test"), tenantHome+msg+"?done=message_tested", "The test message is sent.")
	if sent := e.sentEmails(); len(sent) != before+1 || !strings.HasPrefix(sent[before], userEmail+"\n[Test] Hi\nOurs ") {
		t.Errorf("sent %q", sent[before:])
	}
	if r := b.change(t, "/branding/messages/invitation/sms/en/test"); r.status != 422 || !strings.Contains(r.body, "The test cannot be sent") {
		t.Errorf("SMS without a phone = %d\n%s", r.status, r.body)
	}
	for _, p := range []string{"/branding/messages/reset/email/en", "/branding/messages/invitation/fax/en", "/branding/messages/invitation/email/xx"} {
		if r := b.do(t, "GET", tenantHome+p, nil, nil); r.status != 404 {
			t.Errorf("%s = %d", p, r.status)
		}
	}
	for action, n := range map[string]int{"tenant_policy.updated": 3, "asset.uploaded": 1, "template.updated": 1, "template.tested": 1} {
		if got := e.did(t, action); got != n {
			t.Errorf("%s audited %d times, want %d", action, got, n)
		}
	}

	// After a while both ask for a new sign-in; a test does not.
	e.age(t)
	for _, p := range []string{"/branding", msg} {
		if r := b.change(t, p, "etag", tag, "subject", "Hi", "body", "Later {{.URL}}"); r.status != 303 || !strings.Contains(r.header.Get("Location"), url.QueryEscape(tenantHome+p)) {
			t.Errorf("%s = %d %s", p, r.status, r.header.Get("Location"))
		}
	}
	if r := b.do(t, "GET", page, nil, nil); !strings.Contains(r.body, "<fieldset disabled>") {
		t.Error("the page is not locked")
	}
}

// TestNoticesInTheTenantsWords: a notice about a Membership is in the words of
// its Tenant, by email and SMS, and no other is.
func TestNoticesInTheTenantsWords(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	a.want(t, 200, "", "PUT", "/policy", `{"branding":{"display_name":"Acme"},"sms":{"allowed_countries":["ET"],"daily_budget":10}}`, "If-Match", a.want(t, 200, "", "GET", "/policy", "").etag)
	a.want(t, 200, "", "PUT", "/templates/notice.membership.suspended/email/en", `{"subject":"Ours","body":"{{.Tenant}}"}`, "If-Match", `"0"`)
	a.want(t, 200, "", "PUT", "/templates/notice.membership.suspended/sms/en", `{"body":"Ours {{.Tenant}}"}`, "If-Match", `"0"`)
	// As if saved before such kinds were refused.
	for _, ch := range []string{"email", "sms"} {
		e.exec(t, `INSERT INTO notification_templates (id, tenant_id, kind, channel, locale, subject, body) VALUES ($1, $2, 'notice.account_disabled', $3, 'en', CASE WHEN $3 = 'email' THEN 'Ours' END, 'Ours')`, uuid.New(), e.tenantID, ch)
	}
	tell := func(tenant *uuid.UUID, notice string) {
		t.Helper()
		if err := e.d.Pool.InPlatformTx(t.Context(), func(tx pgx.Tx) error {
			return session.PublishNotice(t.Context(), tx, tenant, e.acct.ID, notice, "", nil)
		}); err != nil {
			t.Fatal(err)
		}
	}
	tell(&e.tenantID, session.NoticeMembershipSuspended)
	tell(nil, session.NoticeAccountDisabled)
	e.notices(t)
	if sent := strings.Join(e.sentEmails(), "|"); !strings.Contains(sent, "\nOurs\nAcme") || strings.Count(sent, "Ours") != 1 {
		t.Errorf("emails %q", sent)
	}
	e.exec(t, `DELETE FROM account_identifiers WHERE account_id = $1`, e.acct.ID)
	e.addPhone(t, e.acct.ID, userPhone)
	tell(&e.tenantID, session.NoticeMembershipSuspended)
	tell(nil, session.NoticeAccountDisabled) // the Tenant pays for it
	e.notices(t)
	if len(e.out.sms) != 2 {
		t.Fatalf("%d SMS", len(e.out.sms))
	}
	for i, ours := range []bool{true, false} {
		if text := e.out.sms[i].Text; strings.HasPrefix(text, "Ours") != ours {
			t.Errorf("SMS %d: %q", i, text)
		}
	}
}
