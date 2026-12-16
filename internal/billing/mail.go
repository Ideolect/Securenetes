package billing

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"time"
)

// Mailer sends one plain-text email. The billing server uses it for sign-in codes.
type Mailer interface {
	Send(to, subject, body string) error
}

// SMTP sends through an SMTP server that offers STARTTLS (for example Amazon SES on port 587). It never sends a
// password or a message over a connection that is not encrypted.
type SMTP struct {
	Addr, User, Pass, From string
	Timeout                time.Duration
}

// NewSMTP checks the settings: host:port, a sender address, and a user and password together or neither.
func NewSMTP(addr, user, pass, from string) (*SMTP, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" {
		return nil, errors.New("SN_SMTP_ADDR must be host:port, like email-smtp.ap-south-1.amazonaws.com:587")
	}
	if !emailRe.MatchString(from) {
		return nil, errors.New("SN_SMTP_FROM must be the sender address, like no-reply@your-domain")
	}
	if (user == "") != (pass == "") {
		return nil, errors.New("set SN_SMTP_USER and SN_SMTP_PASS together")
	}
	return &SMTP{Addr: addr, User: user, Pass: pass, From: from, Timeout: 30 * time.Second}, nil
}

// headerSafe refuses a value that could add a header to the message.
func headerSafe(v string) bool { return !strings.ContainsAny(v, "\r\n") }

// Send delivers one message, or returns why it could not.
func (m *SMTP) Send(to, subject, body string) error {
	if !emailRe.MatchString(to) || !headerSafe(subject) {
		return errors.New("refusing to send: bad recipient or subject")
	}
	host, _, _ := net.SplitHostPort(m.Addr)
	conn, err := net.DialTimeout("tcp", m.Addr, m.Timeout)
	if err != nil {
		return fmt.Errorf("smtp connect: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(m.Timeout))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("smtp hello: %w", err)
	}
	defer c.Close()
	if ok, _ := c.Extension("STARTTLS"); !ok {
		return errors.New("smtp: the server does not offer STARTTLS; refusing to send unencrypted")
	}
	if err := c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
		return fmt.Errorf("smtp starttls: %w", err)
	}
	if m.User != "" {
		if err := c.Auth(smtp.PlainAuth("", m.User, m.Pass, host)); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	if err := c.Mail(m.From); err != nil {
		return fmt.Errorf("smtp from: %w", err)
	}
	if err := c.Rcpt(to); err != nil {
		return fmt.Errorf("smtp to: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	msg := "From: Securenetes <" + m.From + ">\r\nTo: <" + to + ">\r\nSubject: " + subject + "\r\n" +
		"Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" +
		strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")
	if _, err := w.Write([]byte(msg)); err != nil {
		w.Close()
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp send: %w", err)
	}
	return c.Quit()
}
