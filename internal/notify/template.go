package notify

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"text/template"
	"text/template/parse"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fireab/iam/internal/locale"
)

// Kind is what a message is for. Only these values select templates.
type Kind string

// The kinds: one-time codes (CodeData), and notices about the Account's
// security (NoticeData; NoticeKind).
const (
	KindCode  Kind = "code"
	KindReset Kind = "reset" // a password reset code
	// KindInvitation offers a Membership (InvitationData).
	KindInvitation Kind = "invitation"
)

// NoticeKind is the kind of a security notice (session.Notices).
func NoticeKind(notice string) Kind { return Kind("notice." + notice) }

// Channel is how a message travels.
type Channel string

// The channels.
const (
	ChannelEmail Channel = "email"
	ChannelSMS   Channel = "sms"
)

// CodeData fills a KindCode template.
type CodeData struct {
	Code    string
	Minutes int
}

// InvitationData fills a KindInvitation template.
type InvitationData struct {
	Tenant  string // the Tenant's name
	URL     string // the single-use link
	Expires string // when it stops working
}

// NoticeData fills a notice's template.
type NoticeData struct {
	Reason string // the Platform Admin's
	Tenant string // the Tenant's name, for a notice about one
}

// Message is the text of a message before its data is filled in: a
// platform default (Default) or a Tenant's own (notification_templates).
// {{.Name}} stands for a field of the data; nothing else of the template
// language is allowed, since Tenants write these.
type Message struct {
	Subject string // email only
	Body    string
}

// ErrBadTemplate is returned for a text that is not plain text with the
// allowed placeholders, or leaves out the code or link.
var ErrBadTemplate = errors.New("notify: invalid message template")

// Render fills in the message's data: CodeData or InvitationData,
// whose code or link the body must show, or NoticeData.
func (m Message) Render(d any) (subject, body string, err error) {
	if _, code := d.(CodeData); code && !strings.Contains(strings.ReplaceAll(m.Body, " ", ""), "{{.Code}}") {
		return "", "", fmt.Errorf("%w: the body must contain {{.Code}}", ErrBadTemplate)
	}
	if _, link := d.(InvitationData); link && !strings.Contains(strings.ReplaceAll(m.Body, " ", ""), "{{.URL}}") {
		return "", "", fmt.Errorf("%w: the body must contain {{.URL}}", ErrBadTemplate)
	}
	if subject, err = fillIn(m.Subject, d); err != nil {
		return "", "", err
	}
	if strings.ContainsAny(subject, "\r\n") {
		return "", "", fmt.Errorf("%w: the subject must be one line", ErrBadTemplate)
	}
	body, err = fillIn(m.Body, d)
	return subject, body, err
}

// maxSMSLength bounds a Tenant's own SMS text, filled in: longer ones are
// sent, and charged, as many parts, while the budget counts messages.
const maxSMSLength = 320

// CheckSMS refuses a filled-in SMS body that is too long.
func CheckSMS(body string) error {
	if n := utf8.RuneCountInString(body); n > maxSMSLength {
		return fmt.Errorf("%w: %d characters, an SMS has at most %d", ErrBadTemplate, n, maxSMSLength)
	}
	return nil
}

// Validate checks a Tenant's own text for a message before it is saved, by
// filling it in with data as long as what is really sent.
func (m Message) Validate(kind Kind, ch Channel) error {
	if (ch == ChannelEmail) != (strings.TrimSpace(m.Subject) != "") {
		return fmt.Errorf("%w: an email needs a subject, an SMS has none", ErrBadTemplate)
	}
	for _, text := range []string{m.Subject, m.Body} {
		if !utf8.ValidString(text) || strings.ContainsFunc(text, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' }) {
			return fmt.Errorf("%w: control characters are not allowed", ErrBadTemplate)
		}
	}
	_, body, err := m.Render(Sample(kind, "am", ""))
	if err != nil {
		return err
	}
	if strings.TrimSpace(body) == "" {
		return fmt.Errorf("%w: the body is empty", ErrBadTemplate)
	}
	if ch == ChannelSMS {
		return CheckSMS(body)
	}
	return nil
}

// Placeholders are the names a text for kind can use, as {{.Name}}.
func Placeholders(kind Kind) []string {
	var out []string
	for f := range reflect.TypeOf(Sample(kind, "", "")).Fields() {
		out = append(out, f.Name)
	}
	return out
}

// Sample is made-up data to try a text for kind in a language out with. tenant is the name
// of the Tenant, or "" for a made-up one.
func Sample(kind Kind, lang, tenant string) any {
	if tenant == "" {
		tenant = "Example Farmers Union"
	}
	switch kind {
	case KindCode, KindReset:
		return CodeData{Code: "123456", Minutes: 10}
	case KindInvitation:
		return InvitationData{Tenant: tenant, URL: "https://iam.example.com/invite?token=" + strings.Repeat("x", 43), Expires: locale.Minute(lang, time.Date(2030, 9, 30, 9, 0, 0, 0, time.UTC))}
	default:
		return NoticeData{Reason: "An example reason", Tenant: tenant}
	}
}

func fillIn(text string, data any) (string, error) {
	t, err := template.New("message").Option("missingkey=error").Parse(text)
	if err != nil || len(t.Templates()) > 1 {
		return "", fmt.Errorf("%w: only {{.Name}} placeholders are allowed", ErrBadTemplate)
	}
	if t.Tree == nil {
		return "", nil // empty text
	}
	for _, n := range t.Root.Nodes {
		if !plain(n) {
			return "", fmt.Errorf("%w: only {{.Name}} placeholders are allowed", ErrBadTemplate)
		}
	}
	var b bytes.Buffer
	if err := t.Execute(&b, data); err != nil {
		return "", fmt.Errorf("%w: unknown placeholder", ErrBadTemplate)
	}
	return b.String(), nil
}

// plain reports whether a template node is text or a single {{.Field}}.
func plain(n parse.Node) bool {
	switch n := n.(type) {
	case *parse.TextNode:
		return true
	case *parse.ActionNode:
		if len(n.Pipe.Decl) > 0 || len(n.Pipe.Cmds) != 1 || len(n.Pipe.Cmds[0].Args) != 1 {
			return false
		}
		f, ok := n.Pipe.Cmds[0].Args[0].(*parse.FieldNode)
		return ok && len(f.Ident) == 1
	default:
		return false
	}
}

// Locales returns the locales to look a text up in, best first: the
// requested one, its language, then locale.Default.
func Locales(wanted string) []string {
	lang, _, _ := strings.Cut(wanted, "-")
	return slices.Compact([]string{wanted, lang, locale.Default})
}

// Default returns the platform's text for a message.
func Default(kind Kind, ch Channel, locale string) (Message, error) {
	for _, l := range Locales(locale) {
		if m, ok := DefaultIn(kind, ch, l); ok {
			return m, nil
		}
	}
	return Message{}, fmt.Errorf("notify: no template %q for %s", kind, ch)
}

// DefaultIn is Default without falling back to another locale.
func DefaultIn(kind Kind, ch Channel, locale string) (Message, bool) {
	m, ok := defaults[locale+"/"+string(kind)+"."+string(ch)]
	return m, ok
}

//go:embed templates
var templateFS embed.FS

// defaults maps "locale/kind.channel" to the platform's texts, read once
// at start from templates/{locale}/{kind}.{channel}.txt. An email file's
// first line is "Subject: ...", then a blank line, then the body.
var defaults = func() map[string]Message {
	out := map[string]Message{}
	dirs, err := templateFS.ReadDir("templates")
	if err != nil {
		panic(err)
	}
	for _, dir := range dirs {
		files, err := templateFS.ReadDir("templates/" + dir.Name())
		if err != nil {
			panic(err)
		}
		for _, f := range files {
			src, err := templateFS.ReadFile("templates/" + dir.Name() + "/" + f.Name())
			if err != nil {
				panic(err)
			}
			name := strings.TrimSuffix(f.Name(), ".txt")
			m := Message{Body: strings.TrimRight(string(src), "\n")}
			if strings.HasSuffix(name, "."+string(ChannelEmail)) {
				head, body, ok := strings.Cut(string(src), "\n\n")
				subject, found := strings.CutPrefix(head, "Subject: ")
				if !ok || !found {
					panic("notify: template " + f.Name() + " must start with a \"Subject: \" line and a blank line")
				}
				m = Message{Subject: subject, Body: body}
			}
			out[dir.Name()+"/"+name] = m
		}
	}
	return out
}()
