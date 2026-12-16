package billing

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

// fakeMail hands every sent message to the test.
type fakeMail struct{ got chan [3]string }

func (f *fakeMail) Send(to, subject, body string) error {
	f.got <- [3]string{to, subject, body}
	return nil
}

var sentCode = regexp.MustCompile(`code is ([0-9]{6})`)

func (f *fakeMail) code(t *testing.T) string {
	t.Helper()
	select {
	case m := <-f.got:
		c := sentCode.FindStringSubmatch(m[2])
		if c == nil {
			t.Fatalf("no code in %q", m[2])
		}
		return c[1]
	case <-time.After(5 * time.Second):
		t.Fatal("no sign-in email was sent")
	}
	return ""
}

func (f *fakeMail) none(t *testing.T) {
	t.Helper()
	select {
	case m := <-f.got:
		t.Fatalf("an email was sent: %v", m)
	case <-time.After(150 * time.Millisecond):
	}
}

func mailEnv(t *testing.T) (env, *fakeMail) {
	m := &fakeMail{got: make(chan [3]string, 16)}
	return setupWith(t, Options{Mail: m}), m
}

// A company that lost its key signs in with the email it was made with; nobody learns whether an email has a key.
func TestSignInByEmailCode(t *testing.T) {
	e, m := mailEnv(t)
	email := "ops@acme.example"

	if err := e.svc.LoginStart("nobody@else.example"); err != nil {
		t.Fatal("an unknown email gets the same answer", err)
	}
	m.none(t)

	if err := e.svc.LoginStart("OPS@Acme.example "); err != nil {
		t.Fatal(err)
	}
	code := m.code(t)
	if err := e.svc.LoginStart(email); err != nil {
		t.Fatal(err)
	}
	m.none(t) // no second code within a minute

	if _, _, err := e.svc.LoginVerify(email, "12345"); status(err) != 401 {
		t.Fatal("a malformed code", err)
	}
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	if _, _, err := e.svc.LoginVerify(email, wrong); status(err) != 401 {
		t.Fatal("a wrong code", err)
	}
	sid, seat, err := e.svc.LoginVerify(email, code)
	if err != nil || seat.Role != RoleOwner || seat.Tenant.ID != e.t.ID {
		t.Fatal(seat, err)
	}
	if _, err := e.svc.SeatOf(sid); err != nil {
		t.Fatal("the session works", err)
	}
	if _, _, err := e.svc.LoginVerify(email, code); status(err) != 401 {
		t.Fatal("a code works once", err)
	}

	// five wrong guesses end a code, even before the right one
	*e.clock += LoginResendAfter
	if err := e.svc.LoginStart(email); err != nil {
		t.Fatal(err)
	}
	code = m.code(t)
	for i := 0; i < LoginCodeTries; i++ {
		g := "999999"
		if code == g {
			g = "888888"
		}
		_, _, _ = e.svc.LoginVerify(email, g)
	}
	if _, _, err := e.svc.LoginVerify(email, code); status(err) != 401 {
		t.Fatal("after too many wrong guesses the right code stops working too", err)
	}

	// an expired code does not work
	*e.clock += LoginResendAfter
	if err := e.svc.LoginStart(email); err != nil {
		t.Fatal(err)
	}
	code = m.code(t)
	*e.clock += LoginCodeTTL + 1
	if _, _, err := e.svc.LoginVerify(email, code); status(err) != 401 {
		t.Fatal("an expired code", err)
	}

	// at most LoginSendsPerHour codes an hour (3 sent so far)
	for i := 0; i < 2; i++ {
		*e.clock += LoginResendAfter
		if err := e.svc.LoginStart(email); err != nil {
			t.Fatal(err)
		}
		m.code(t)
	}
	*e.clock += LoginResendAfter
	if err := e.svc.LoginStart(email); err != nil {
		t.Fatal(err)
	}
	m.none(t)
	*e.clock += 3600
	if err := e.svc.LoginStart(email); err != nil {
		t.Fatal(err)
	}
	m.code(t)

	// a revoked company cannot sign in by email
	if _, err := e.svc.Revoke(e.t.ID, "abuse", "admin"); err != nil {
		t.Fatal(err)
	}
	*e.clock += LoginResendAfter
	if err := e.svc.LoginStart(email); err != nil {
		t.Fatal(err)
	}
	m.none(t)
}

func TestSignInByEmailNeedsAMailer(t *testing.T) {
	e := setup(t)
	if err := e.svc.LoginStart("ops@acme.example"); status(err) != 503 {
		t.Fatal("without a mailer the server says so", err)
	}
	if _, _, err := e.svc.Signup("Acme Again", "ops@acme.example", ""); status(err) != 409 ||
		!strings.Contains(err.Error(), "Sign in with email") {
		t.Fatal("a second sign-up with the same email points to sign-in", err)
	}
}

// Over HTTP: email → code → dashboard session → the owner makes a new key, and the old one stops.
func TestSignInByEmailOverHTTPAndNewKey(t *testing.T) {
	e, m := mailEnv(t)
	oldKey := ""
	tn, k, err := e.svc.CreateTenant("Key Co", "keys@key.example", "startup")
	if err != nil {
		t.Fatal(err)
	}
	oldKey = k
	h, err := Handler(e.svc, strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	c := srv.Client()
	c.Jar = jar
	post := func(path, body string) (int, map[string]any) {
		req, _ := http.NewRequest("POST", srv.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", srv.URL)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	if code, out := post("/app/login/email", `{"email":"keys@key.example"}`); code != 200 || out["note"] == nil {
		t.Fatal(code, out)
	}
	code := m.code(t)
	if st, out := post("/app/login/code", `{"email":"keys@key.example","code":"`+code+`"}`); st != 200 {
		t.Fatal(st, out)
	}
	st, out := post("/app/api/key/rotate", `{}`)
	newKey, _ := out["key"].(string)
	if st != 201 || !strings.HasPrefix(newKey, "snk_") {
		t.Fatal(st, out)
	}
	if _, err := e.svc.TenantByKey(oldKey); err == nil {
		t.Fatal("the old key must stop")
	}
	if got, err := e.svc.TenantByKey(newKey); err != nil || got.ID != tn.ID {
		t.Fatal("the new key opens the same company", err)
	}
}

// The SMTP sender refuses to send over a connection that cannot be encrypted, and refuses header injection.
func TestSMTPRefusesPlainConnectionsAndHeaderInjection(t *testing.T) {
	if _, err := NewSMTP("no-port", "", "", "a@b.example"); err == nil {
		t.Fatal("host:port is required")
	}
	if _, err := NewSMTP("smtp.example:587", "u", "", "a@b.example"); err == nil {
		t.Fatal("user and password go together")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() { // an SMTP server without STARTTLS
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		w := bufio.NewWriter(conn)
		r := bufio.NewReader(conn)
		w.WriteString("220 plain.example ESMTP\r\n")
		w.Flush()
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				w.WriteString("250-plain.example\r\n250 AUTH PLAIN\r\n")
			case strings.HasPrefix(line, "QUIT"):
				w.WriteString("221 bye\r\n")
				w.Flush()
				return
			default:
				w.WriteString("250 ok\r\n")
			}
			w.Flush()
		}
	}()
	m, err := NewSMTP(ln.Addr().String(), "u", "p", "no-reply@sn.example")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Send("ops@acme.example", "hi", "body"); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatal("must refuse a server without STARTTLS", err)
	}
	if err := m.Send("ops@acme.example", "hi\r\nBcc: x@evil.example", "body"); err == nil {
		t.Fatal("must refuse header injection")
	}
}
