package notify

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"strings"
	"time"
)

// Email is one plain-text message to one recipient.
type Email struct {
	To      string
	Subject string
	Text    string
}

// SMS is one text message to one phone number (E.164).
type SMS struct {
	To   string
	Text string
}

// EmailSender delivers email: SMTP, or HTTP for a transactional email API.
type EmailSender interface {
	SendEmail(ctx context.Context, e Email) error
}

// SMSSender delivers SMS: HTTP for a gateway or aggregator, SMSSink in dev.
type SMSSender interface {
	SendSMS(ctx context.Context, m SMS) error
}

// Notifier is the configured providers (docs/09-tech-stack.md). A nil one
// means the IAM cannot send on that channel.
type Notifier struct {
	Email EmailSender
	SMS   SMSSender
}

// SMTPConfig configures the SMTP adapter.
type SMTPConfig struct {
	// URL is smtp://[user:password@]host:port (STARTTLS) or
	// smtps://[user:password@]host:port (implicit TLS).
	URL string
	// From is the sender, e.g. "Central IAM <no-reply@iam.example.com>".
	From string
	// AllowPlaintext permits a server without STARTTLS. Only for dev
	// (Mailpit); never set it in staging or production.
	AllowPlaintext bool
	// Timeout bounds one delivery (connect to QUIT). Default 10 s.
	Timeout time.Duration
}

// SMTP sends email over SMTP.
type SMTP struct {
	addr, host     string
	implicitTLS    bool
	allowPlaintext bool
	from           *mail.Address
	user, password string
	timeout        time.Duration
}

// NewSMTP validates cfg and returns the adapter. Errors never include the
// URL, which may carry a password.
func NewSMTP(cfg SMTPConfig) (*SMTP, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "smtp" && u.Scheme != "smtps") || u.Hostname() == "" || u.Port() == "" {
		return nil, errors.New("notify: SMTP URL must be smtp://host:port or smtps://host:port")
	}
	from, err := mail.ParseAddress(cfg.From)
	if err != nil {
		return nil, fmt.Errorf("notify: invalid sender %q", cfg.From)
	}
	s := &SMTP{
		addr: u.Host, host: u.Hostname(), implicitTLS: u.Scheme == "smtps",
		allowPlaintext: cfg.AllowPlaintext, from: from, timeout: cfg.Timeout,
	}
	if u.User != nil {
		s.user = u.User.Username()
		s.password, _ = u.User.Password()
	}
	if s.timeout <= 0 {
		s.timeout = 10 * time.Second
	}
	return s, nil
}

// SendEmail delivers e. The connection is bounded by ctx and the adapter's
// timeout. Credentials are sent only over TLS (net/smtp's PLAIN auth refuses
// otherwise, except to localhost).
func (s *SMTP) SendEmail(ctx context.Context, e Email) error {
	to, err := mail.ParseAddress(e.To)
	if err != nil {
		return errors.New("notify: invalid recipient address")
	}
	msg, err := s.message(to, e)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.addr)
	if err != nil {
		return fmt.Errorf("notify: smtp connect: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	// Closing the connection when ctx ends aborts a stalled exchange.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	tlsConfig := &tls.Config{ServerName: s.host, MinVersion: tls.VersionTLS12}
	if s.implicitTLS {
		conn = tls.Client(conn, tlsConfig)
	}
	c, err := smtp.NewClient(conn, s.host)
	if err != nil {
		return fmt.Errorf("notify: smtp greeting: %w", err)
	}
	defer func() { _ = c.Close() }()
	if !s.implicitTLS {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(tlsConfig); err != nil {
				return fmt.Errorf("notify: smtp starttls: %w", err)
			}
		} else if !s.allowPlaintext {
			return errors.New("notify: SMTP server does not offer STARTTLS")
		}
	}
	if s.user != "" {
		if err := c.Auth(smtp.PlainAuth("", s.user, s.password, s.host)); err != nil {
			return fmt.Errorf("notify: smtp auth: %w", err)
		}
	}
	if err := c.Mail(s.from.Address); err != nil {
		return fmt.Errorf("notify: smtp MAIL FROM: %w", withoutReply(err))
	}
	if err := c.Rcpt(to.Address); err != nil {
		return fmt.Errorf("notify: smtp RCPT TO: %w", withoutReply(err))
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("notify: smtp DATA: %w", withoutReply(err))
	}
	if _, err := w.Write(msg); err != nil {
		return fmt.Errorf("notify: smtp write: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("notify: smtp end of data: %w", withoutReply(err))
	}
	return c.Quit()
}

// message builds the RFC 5322 message. Header values are checked for line
// breaks so a subject cannot inject headers; the body is quoted-printable.
func (s *SMTP) message(to *mail.Address, e Email) ([]byte, error) {
	if strings.ContainsAny(e.Subject, "\r\n") {
		return nil, errors.New("notify: subject must be one line")
	}
	var id [16]byte
	_, _ = rand.Read(id[:])
	_, domain, _ := strings.Cut(s.from.Address, "@")

	var b strings.Builder
	header := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	header("From", s.from.String())
	header("To", to.String())
	header("Subject", mime.QEncoding.Encode("utf-8", e.Subject))
	header("Date", time.Now().UTC().Format(time.RFC1123Z))
	header("Message-ID", "<"+hex.EncodeToString(id[:])+"@"+domain+">")
	header("MIME-Version", "1.0")
	header("Content-Type", "text/plain; charset=utf-8")
	header("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	qp := quotedprintable.NewWriter(&b)
	if _, err := qp.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(e.Text, "\r\n", "\n"), "\n", "\r\n"))); err != nil {
		return nil, err
	}
	if err := qp.Close(); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

// withoutReply keeps the code of a server's refusal but not its text, which
// often repeats the recipient's address and would end up in the logs.
func withoutReply(err error) error {
	var reply *textproto.Error
	if errors.As(err, &reply) {
		return fmt.Errorf("server answered %d", reply.Code)
	}
	return err
}
