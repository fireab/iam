package notify

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRenderVerifyEmail(t *testing.T) {
	subject, body, err := Render(KindVerifyEmail, "am", struct {
		Code    string
		Minutes int
	}{"042133", 10})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(subject, "042133") || !strings.Contains(body, "042133") || !strings.Contains(body, "10 minutes") {
		t.Errorf("subject %q body %q", subject, body)
	}
	if _, _, err := Render(KindVerifyEmail, "en", struct{ Code string }{"1"}); err == nil {
		t.Error("missing template field accepted")
	}
	if _, _, err := Render("nope", "en", nil); err == nil {
		t.Error("unknown template accepted")
	}
}

// fakeSMTP is a minimal SMTP server that records one message.
type fakeSMTP struct {
	addr     string
	starttls bool
	got      chan string // the DATA section
	cmds     chan string // every command line
}

func newFakeSMTP(t *testing.T, starttls bool) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	f := &fakeSMTP{addr: ln.Addr().String(), starttls: starttls, got: make(chan string, 1), cmds: make(chan string, 32)}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		r, w := bufio.NewReader(conn), conn
		say := func(s string) { _, _ = fmt.Fprintf(w, "%s\r\n", s) }
		say("220 fake ESMTP")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			f.cmds <- line
			switch cmd := strings.ToUpper(strings.SplitN(line, " ", 2)[0]); cmd {
			case "EHLO":
				if f.starttls {
					say("250-fake")
					say("250 STARTTLS")
				} else {
					say("250 fake")
				}
			case "MAIL", "RCPT", "RSET", "NOOP":
				say("250 ok")
			case "DATA":
				say("354 go ahead")
				var b strings.Builder
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if l == ".\r\n" {
						break
					}
					b.WriteString(l)
				}
				f.got <- b.String()
				say("250 queued")
			case "QUIT":
				say("221 bye")
				return
			default:
				say("502 not implemented")
			}
		}
	}()
	return f
}

func TestSMTPSendsPlainTextMessage(t *testing.T) {
	f := newFakeSMTP(t, false)
	s, err := NewSMTP(SMTPConfig{URL: "smtp://" + f.addr, From: "Central IAM <no-reply@iam.test>", AllowPlaintext: true})
	if err != nil {
		t.Fatal(err)
	}
	text := "Hello Ana,\nyour code is 123456. Ünïcode ok.\n.\nbye"
	if err := s.SendEmail(context.Background(), Email{To: "ana@example.com", Subject: "Código 123456", Text: text}); err != nil {
		t.Fatal(err)
	}
	msg := <-f.got
	head, body, _ := strings.Cut(msg, "\r\n\r\n")
	for _, want := range []string{"From: \"Central IAM\" <no-reply@iam.test>", "To: <ana@example.com>", "Subject: =?utf-8?q?", "Content-Transfer-Encoding: quoted-printable", "Message-ID: <"} {
		if !strings.Contains(head, want) {
			t.Errorf("headers lack %q:\n%s", want, head)
		}
	}
	// SMTP dot-stuffing turned the lone "." line into ".."; undo it, then
	// decode the quoted-printable body.
	decoded, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(strings.ReplaceAll(body, "\r\n..", "\r\n."))))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.ReplaceAll(string(decoded), "\r\n", "\n"); strings.TrimRight(got, "\n") != text {
		t.Errorf("body = %q, want %q", got, text)
	}
}

func TestSMTPRefusesPlaintextAndInjection(t *testing.T) {
	f := newFakeSMTP(t, false)
	s, _ := NewSMTP(SMTPConfig{URL: "smtp://" + f.addr, From: "no-reply@iam.test"})
	if err := s.SendEmail(context.Background(), Email{To: "ana@example.com", Subject: "x", Text: "y"}); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("plaintext server accepted without AllowPlaintext: %v", err)
	}
	for _, e := range []Email{
		{To: "ana@example.com", Subject: "hi\r\nBcc: evil@example.com", Text: "y"},
		{To: "ana@example.com\r\nBcc: evil@example.com", Subject: "hi", Text: "y"},
		{To: "not an address", Subject: "hi", Text: "y"},
	} {
		if err := s.SendEmail(context.Background(), e); err == nil {
			t.Errorf("accepted %+v", e)
		}
	}
	if _, err := NewSMTP(SMTPConfig{URL: "http://x:25", From: "a@b.c"}); err == nil {
		t.Error("non-SMTP URL accepted")
	}
	if _, err := NewSMTP(SMTPConfig{URL: "smtp://user:s3cret@x", From: "a@b.c"}); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("URL without port: %v", err)
	}
}

func TestSMTPHonoursContext(t *testing.T) {
	// A server that accepts and then never greets.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer func() { _ = c.Close() }()
			time.Sleep(5 * time.Second)
		}
	}()
	s, _ := NewSMTP(SMTPConfig{URL: "smtp://" + ln.Addr().String(), From: "a@b.c", AllowPlaintext: true})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := s.SendEmail(ctx, Email{To: "ana@example.com", Subject: "x", Text: "y"}); err == nil {
		t.Fatal("send to a silent server succeeded")
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("send took %v despite a 200ms context", time.Since(start))
	}
}

// Integration: needs IAM_TEST_SMTP_URL and IAM_TEST_MAILPIT_URL (the dev
// stack's smtp://localhost:1025 and http://localhost:8025).
func TestSMTPToMailpit(t *testing.T) {
	smtpURL, api := os.Getenv("IAM_TEST_SMTP_URL"), os.Getenv("IAM_TEST_MAILPIT_URL")
	if smtpURL == "" || api == "" {
		t.Skip("IAM_TEST_SMTP_URL / IAM_TEST_MAILPIT_URL not set (run `make test-integration` with the dev stack up)")
	}
	s, err := NewSMTP(SMTPConfig{URL: smtpURL, From: "Central IAM <no-reply@iam.test>", AllowPlaintext: true})
	if err != nil {
		t.Fatal(err)
	}
	to := fmt.Sprintf("mailpit-%d@example.com", time.Now().UnixNano())
	if err := s.SendEmail(context.Background(), Email{To: to, Subject: "Mailpit test", Text: "hello"}); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(api + "/api/v1/search?query=" + url.QueryEscape("to:"+to))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var found struct {
		MessagesCount int `json:"messages_count"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&found); err != nil {
		t.Fatal(err)
	}
	if found.MessagesCount != 1 {
		t.Errorf("mailpit has %d messages to %s, want 1", found.MessagesCount, to)
	}
}
