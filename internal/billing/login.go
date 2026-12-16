package billing

import (
	"crypto/hmac"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"math/big"
	"regexp"
	"strings"
)

// Sign-in by email: a company that already has a key (one per email) and lost it, or is on a new machine, gets a
// one-time code by email and is signed in to its dashboard, where the owner can make a new key. Nothing tells a
// stranger whether an email has a company: the answer to "send me a code" is the same either way.
const loginSchema = `
CREATE TABLE IF NOT EXISTS login_codes (email TEXT PRIMARY KEY, code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0, sent_at INTEGER NOT NULL, window_start INTEGER NOT NULL, sends INTEGER NOT NULL);`

const (
	// LoginCodeTTL: a code works for this many seconds.
	LoginCodeTTL = 600
	// LoginCodeTries: wrong guesses before a code stops working.
	LoginCodeTries = 5
	// LoginResendAfter: no new code for the same email sooner than this (seconds).
	LoginResendAfter = 60
	// LoginSendsPerHour: codes for one email in an hour.
	LoginSendsPerHour = 5
)

var codeRe = regexp.MustCompile(`^[0-9]{6}$`)

// mailSlots bounds the emails being sent at once.
var mailSlots = make(chan struct{}, 8)

func newCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func codeHash(email, code string) string { return HashKey(email + "\x00" + code) }

// LoginStart sends a sign-in code to the email if a company has it. It answers the same whether or not one does.
func (s *Service) LoginStart(email string) error {
	if s.mail == nil {
		return bad(503, "sign-in by email is not switched on on this server yet; write to support from this "+
			"email to get a new key")
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if !emailRe.MatchString(email) {
		return bad(400, "give the work email your company key was made with")
	}
	var tid string
	err := s.db.QueryRow("SELECT id FROM tenants WHERE email=? AND status='active' LIMIT 1", email).Scan(&tid)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // same answer as when it exists
	}
	if err != nil {
		return err
	}
	code, err := newCode()
	if err != nil {
		return err
	}
	now := s.Now()
	send := false
	err = s.tx(func(t *sql.Tx) error {
		var sent, win, sends int64
		err := t.QueryRow("SELECT sent_at, window_start, sends FROM login_codes WHERE email=?", email).Scan(&sent, &win, &sends)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			win, sends = now, 0
		case err != nil:
			return err
		case now-sent < LoginResendAfter:
			return nil // the last code is still on its way
		case now-win >= 3600:
			win, sends = now, 0
		}
		if sends >= LoginSendsPerHour {
			return nil
		}
		if _, err := t.Exec("INSERT INTO login_codes (email, code_hash, expires_at, attempts, sent_at, window_start, sends) "+
			"VALUES (?,?,?,0,?,?,?) ON CONFLICT(email) DO UPDATE SET code_hash=excluded.code_hash, "+
			"expires_at=excluded.expires_at, attempts=0, sent_at=excluded.sent_at, window_start=excluded.window_start, "+
			"sends=excluded.sends", email, codeHash(email, code), now+LoginCodeTTL, now, win, sends+1); err != nil {
			return err
		}
		send = true
		return s.audit(t, tid, "signin.code_sent", map[string]any{})
	})
	if err != nil || !send {
		return err
	}
	body := "SOLUTION: your Securenetes sign-in code is " + code + "\n\n" +
		"Type it on the sign-in page within 10 minutes. It works once.\n" +
		"If you did not ask for it, you can ignore this email: nobody can sign in without the code.\n"
	select {
	case mailSlots <- struct{}{}:
	default:
		return bad(503, "too many sign-in emails are going out right now; try again in a minute")
	}
	go func() { // sent after the answer, so how long it takes tells nothing about the email
		defer func() { <-mailSlots }()
		if err := s.mail.Send(email, "Your Securenetes sign-in code", body); err != nil {
			log.Printf("billing: sign-in code email for tenant %s failed: %v", tid, err)
		}
	}()
	return nil
}

// LoginVerify checks a code and opens an owner's dashboard session. A code works once, for LoginCodeTTL seconds,
// and stops after LoginCodeTries wrong guesses.
func (s *Service) LoginVerify(email, code string) (string, Seat, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	code = strings.TrimSpace(code)
	wrong := bad(401, "that code is wrong or has expired; ask for a new one")
	if !emailRe.MatchString(email) || !codeRe.MatchString(code) {
		return "", Seat{}, wrong
	}
	now := s.Now()
	ok := false
	err := s.tx(func(t *sql.Tx) error {
		var h string
		var exp, tries int64
		err := t.QueryRow("SELECT code_hash, expires_at, attempts FROM login_codes WHERE email=?", email).Scan(&h, &exp, &tries)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if exp <= now || tries >= LoginCodeTries {
			_, err := t.Exec("UPDATE login_codes SET code_hash='', expires_at=0 WHERE email=?", email)
			return err
		}
		if !hmac.Equal([]byte(h), []byte(codeHash(email, code))) {
			_, err := t.Exec("UPDATE login_codes SET attempts=attempts+1 WHERE email=?", email)
			return err
		}
		ok = true
		_, err = t.Exec("UPDATE login_codes SET code_hash='', expires_at=0 WHERE email=?", email) // used once
		return err
	})
	if err != nil {
		return "", Seat{}, err
	}
	if !ok {
		return "", Seat{}, wrong
	}
	var tid string
	if err := s.db.QueryRow("SELECT id FROM tenants WHERE email=? AND status='active' LIMIT 1", email).Scan(&tid); err != nil {
		return "", Seat{}, wrong
	}
	tn, err := s.Tenant(tid)
	if err != nil {
		return "", Seat{}, err
	}
	return s.startSession(Seat{Tenant: tn, Role: RoleOwner, Name: tn.Name + " (owner)"})
}
