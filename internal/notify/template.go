package notify

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"strings"
	"text/template"
)

// Kind is a notification template. Only these values select templates.
type Kind string

// The template kinds.
const (
	KindVerifyEmail Kind = "verify_email"
)

// DefaultLocale is used when a template has no translation for the
// requested locale.
const DefaultLocale = "en"

//go:embed templates
var templateFS embed.FS

// Render fills the email template for kind in locale (falling back to
// DefaultLocale). A template's first line is "Subject: ...", then a blank
// line, then the plain-text body.
func Render(kind Kind, locale string, data any) (subject, body string, err error) {
	t := lookup(kind, locale)
	if t == nil {
		return "", "", fmt.Errorf("notify: no template %q", kind)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return "", "", fmt.Errorf("notify: render %q: %w", kind, err)
	}
	head, body, ok := strings.Cut(buf.String(), "\n\n")
	subject, found := strings.CutPrefix(head, "Subject: ")
	if !ok || !found || strings.ContainsAny(subject, "\r\n") {
		return "", "", errors.New("notify: template must start with a one-line \"Subject: \" header and a blank line")
	}
	return subject, body, nil
}

func lookup(kind Kind, locale string) *template.Template {
	for _, l := range []string{locale, DefaultLocale} {
		if t := byLocale[l+"/"+string(kind)]; t != nil {
			return t
		}
	}
	return nil
}

// byLocale maps "locale/kind" to its template: the platform defaults, parsed
// once at start. Per-Tenant templates (notification_templates, docs/05 §2)
// arrive with tenancy.
var byLocale = func() map[string]*template.Template {
	m := map[string]*template.Template{}
	entries, err := templateFS.ReadDir("templates")
	if err != nil {
		panic(err)
	}
	for _, dir := range entries {
		files, err := templateFS.ReadDir("templates/" + dir.Name())
		if err != nil {
			panic(err)
		}
		for _, f := range files {
			name := strings.TrimSuffix(f.Name(), ".txt")
			src, err := templateFS.ReadFile("templates/" + dir.Name() + "/" + f.Name())
			if err != nil {
				panic(err)
			}
			m[dir.Name()+"/"+name] = template.Must(template.New(name).Option("missingkey=error").Parse(string(src)))
		}
	}
	return m
}()
