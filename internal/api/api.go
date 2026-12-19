// Package api is the Securenetes control plane behind the dashboard and the GitHub App.
//
// GitHub App flow
//  1. Dashboard asks GET /v1/github/install-url -> GitHub install link with a signed `state` for this tenant.
//  2. Customer installs the app; GitHub sends a signed `installation` webhook (stored, unclaimed).
//  3. GitHub redirects to the dashboard with installation_id + state; dashboard calls POST /v1/github/setup.
//     The installation is bound to the tenant only if the state signature is valid and fresh, the signed
//     webhook for that installation already arrived, and nobody claimed it before.
//  4. Every push / pull_request webhook (signature checked, delivery id de-duplicated) queues a scan job.
//  5. The runner (customer CI action or hosted worker) posts its report to POST /v1/reports.
//
// Auth: GitHub -> API is HMAC-SHA256 of the raw body (X-Hub-Signature-256); dashboard / runner -> API is a
// Bearer tenant key (stored hashed); admin is a Bearer admin token.
package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure Go SQLite
)

// StateTTL: an install link is valid this long.
const StateTTL = 3600

// MaxBody of a webhook.
const MaxBody = 5 * 1024 * 1024

const schema = `
CREATE TABLE IF NOT EXISTS tenants (id TEXT PRIMARY KEY, name TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS installations (id INTEGER PRIMARY KEY, account TEXT NOT NULL, tenant_id TEXT REFERENCES tenants(id),
    created_at INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS deliveries (id TEXT PRIMARY KEY, received_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS repos (id INTEGER PRIMARY KEY AUTOINCREMENT, installation_id INTEGER NOT NULL, full_name TEXT NOT NULL,
    UNIQUE (installation_id, full_name));
CREATE TABLE IF NOT EXISTS jobs (id INTEGER PRIMARY KEY AUTOINCREMENT, repo_id INTEGER NOT NULL REFERENCES repos(id), sha TEXT NOT NULL,
    pr INTEGER, event TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued', created_at INTEGER NOT NULL, UNIQUE (repo_id, sha, event));
CREATE TABLE IF NOT EXISTS reports (id INTEGER PRIMARY KEY AUTOINCREMENT, repo_id INTEGER NOT NULL REFERENCES repos(id), sha TEXT NOT NULL,
    total INTEGER NOT NULL, critical_high INTEGER NOT NULL, fixable INTEGER NOT NULL, body TEXT NOT NULL, created_at INTEGER NOT NULL);`

// Settings come from the environment.
type Settings struct {
	WebhookSecret, StateSecret, AdminToken, AppSlug, DBPath string
}

// SettingsFromEnv reads GITHUB_WEBHOOK_SECRET, SN_STATE_SECRET, SN_ADMIN_TOKEN (32+ chars each), GITHUB_APP_SLUG, SN_API_DB.
func SettingsFromEnv(get func(string) string) (Settings, error) {
	s := Settings{get("GITHUB_WEBHOOK_SECRET"), get("SN_STATE_SECRET"), get("SN_ADMIN_TOKEN"), get("GITHUB_APP_SLUG"), get("SN_API_DB")}
	if s.AppSlug == "" {
		s.AppSlug = "securenetes"
	}
	if s.DBPath == "" {
		s.DBPath = "securenetes-api.db"
	}
	for name, v := range map[string]string{"GITHUB_WEBHOOK_SECRET": s.WebhookSecret, "SN_STATE_SECRET": s.StateSecret,
		"SN_ADMIN_TOKEN": s.AdminToken} {
		if len(v) < 32 {
			return s, fmt.Errorf("%s must be set to 32+ random characters", name)
		}
	}
	return s, nil
}

// Server is the API.
type Server struct {
	s   Settings
	db  *sql.DB
	Now func() int64
}

// New opens the database.
func New(s Settings) (*Server, error) {
	db, err := sql.Open("sqlite", "file:"+s.DBPath+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(10000)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Server{s, db, func() int64 { return time.Now().Unix() }}, nil
}

// Close the database.
func (a *Server) Close() error { return a.db.Close() }

type httpErr struct {
	status int
	msg    string
}

func (e httpErr) Error() string { return e.msg }

func fail(status int, msg string) error { return httpErr{status, msg} }

func hashKey(k string) string { h := sha256.Sum256([]byte(k)); return hex.EncodeToString(h[:]) }

func sign(secret, msg string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(msg))
	return hex.EncodeToString(m.Sum(nil))
}

func eq(a, b string) bool { return hmac.Equal([]byte(a), []byte(b)) }

func bearer(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

type tenant struct{ ID, Name string }

func (a *Server) tenant(r *http.Request) (tenant, error) {
	var t tenant
	tok := bearer(r)
	if tok == "" || a.db.QueryRow("SELECT id, name FROM tenants WHERE key_hash=?", hashKey(tok)).Scan(&t.ID, &t.Name) != nil {
		return t, fail(401, "invalid tenant key")
	}
	return t, nil
}

func (a *Server) admin(r *http.Request) error {
	if !eq(bearer(r), a.s.AdminToken) {
		return fail(401, "admin token required")
	}
	return nil
}

func read(r *http.Request, max int64) ([]byte, error) {
	if r.ContentLength > max {
		return nil, fail(413, "payload too large")
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	if err != nil {
		return nil, fail(400, "could not read the body")
	}
	if int64(len(b)) > max {
		return nil, fail(413, "payload too large")
	}
	return b, nil
}

// decode reads a JSON object into v, refusing unknown types (422 like the FastAPI version).
func decode(r *http.Request, v any) error {
	b, err := read(r, 1<<20)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fail(422, "invalid body: "+err.Error())
	}
	return nil
}

func (a *Server) tx(fn func(*sql.Tx) error) error {
	t, err := a.db.Begin()
	if err != nil {
		return err
	}
	if err := fn(t); err != nil {
		t.Rollback()
		return err
	}
	return t.Commit()
}

// Handler routes every request.
func (a *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status, out, err := a.route(r)
		if err != nil {
			var he httpErr
			if errors.As(err, &he) {
				status, out = he.status, map[string]string{"detail": he.msg}
			} else {
				log.Printf("api: internal error on %s: %v", r.URL.Path, err) // never leak internals
				status, out = 500, map[string]string{"detail": "internal error"}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(out)
	})
}

var (
	reportsPath = regexp.MustCompile(`^/v1/repos/([^/]+)/([^/]+)/reports$`)
	repoRe      = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	shaRe       = regexp.MustCompile(`^[0-9a-f]{7,40}$`)
)

func (a *Server) route(r *http.Request) (int, any, error) {
	p, m := r.URL.Path, r.Method
	switch {
	case m == "GET" && p == "/healthz":
		return 200, map[string]bool{"ok": true}, nil
	case m == "POST" && p == "/v1/admin/tenants":
		return a.createTenant(r)
	case m == "GET" && p == "/v1/github/install-url":
		return a.installURL(r)
	case m == "POST" && p == "/v1/github/setup":
		return a.setup(r)
	case m == "POST" && p == "/v1/github/webhook":
		return a.webhook(r)
	case m == "GET" && p == "/v1/repos":
		return a.repos(r)
	case m == "POST" && p == "/v1/reports":
		return a.postReport(r)
	case m == "GET" && reportsPath.MatchString(p):
		g := reportsPath.FindStringSubmatch(p)
		return a.listReports(r, g[1]+"/"+g[2])
	}
	return 404, map[string]string{"detail": "Not Found"}, nil
}

func (a *Server) createTenant(r *http.Request) (int, any, error) {
	if err := a.admin(r); err != nil {
		return 0, nil, err
	}
	var body struct {
		Name *string `json:"name"`
	}
	if err := decode(r, &body); err != nil {
		return 0, nil, err
	}
	if body.Name == nil || len(*body.Name) < 1 || len(*body.Name) > 200 {
		return 0, nil, fail(422, "name must be 1..200 characters")
	}
	kb := make([]byte, 32)
	ib := make([]byte, 8)
	if _, err := rand.Read(kb); err != nil {
		return 0, nil, err
	}
	if _, err := rand.Read(ib); err != nil {
		return 0, nil, err
	}
	key, id := "snk_"+base64.RawURLEncoding.EncodeToString(kb), "tn_"+hex.EncodeToString(ib)
	if _, err := a.db.Exec("INSERT INTO tenants VALUES (?,?,?,?)", id, *body.Name, hashKey(key), a.Now()); err != nil {
		return 0, nil, err
	}
	return 201, map[string]string{"tenant_id": id, "api_key": key, "note": "shown once; store it now"}, nil
}

func (a *Server) installURL(r *http.Request) (int, any, error) {
	t, err := a.tenant(r)
	if err != nil {
		return 0, nil, err
	}
	ts := strconv.FormatInt(a.Now(), 10)
	state := t.ID + "." + ts + "." + sign(a.s.StateSecret, t.ID+"."+ts)
	return 200, map[string]string{"url": "https://github.com/apps/" + a.s.AppSlug + "/installations/new?" +
		url.Values{"state": {state}}.Encode()}, nil
}

func (a *Server) setup(r *http.Request) (int, any, error) {
	t, err := a.tenant(r)
	if err != nil {
		return 0, nil, err
	}
	var body struct {
		InstallationID *int64  `json:"installation_id"`
		State          *string `json:"state"`
	}
	if err := decode(r, &body); err != nil {
		return 0, nil, err
	}
	if body.InstallationID == nil || body.State == nil || len(*body.State) > 500 {
		return 0, nil, fail(422, "installation_id and state (max 500 characters) are required")
	}
	parts := strings.Split(*body.State, ".")
	if len(parts) != 3 {
		return 0, nil, fail(400, "bad state")
	}
	tid, ts, sig := parts[0], parts[1], parts[2]
	if tid != t.ID || !eq(sig, sign(a.s.StateSecret, tid+"."+ts)) {
		return 0, nil, fail(403, "state does not belong to you")
	}
	tsn, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || a.Now()-tsn > StateTTL {
		return 0, nil, fail(403, "state expired: start the install again")
	}
	var account string
	err = a.tx(func(tx *sql.Tx) error {
		var owner sql.NullString
		var created int64
		err := tx.QueryRow("SELECT account, tenant_id, created_at FROM installations WHERE id=? AND deleted=0", *body.InstallationID).
			Scan(&account, &owner, &created)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return fail(409, "GitHub has not confirmed this installation yet; retry in a few seconds")
		case err != nil:
			return err
		case owner.Valid && owner.String != t.ID:
			return fail(403, "installation already belongs to another account")
		case created < tsn-60:
			return fail(403, "installation is older than this install attempt")
		}
		_, err = tx.Exec("UPDATE installations SET tenant_id=? WHERE id=?", t.ID, *body.InstallationID)
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	return 200, map[string]any{"installation_id": *body.InstallationID, "account": account, "bound": true}, nil
}

func (a *Server) webhook(r *http.Request) (int, any, error) {
	raw, err := read(r, MaxBody)
	if err != nil {
		return 0, nil, err
	}
	if !validSignature(a.s.WebhookSecret, r.Header.Get("X-Hub-Signature-256"), raw) {
		return 0, nil, fail(401, "bad signature")
	}
	delivery := r.Header.Get("X-GitHub-Delivery")
	if delivery == "" {
		return 0, nil, fail(400, "missing delivery id")
	}
	dup := false
	if err := a.tx(func(tx *sql.Tx) error {
		var x int
		if tx.QueryRow("SELECT 1 FROM deliveries WHERE id=?", delivery).Scan(&x) == nil {
			dup = true
			return nil
		}
		_, err := tx.Exec("INSERT INTO deliveries VALUES (?,?)", delivery, a.Now())
		return err
	}); err != nil {
		return 0, nil, err
	}
	if dup {
		return 202, map[string]string{"result": "duplicate"}, nil
	}
	ev, err := parseEventJSON(raw)
	if err != nil {
		return 0, nil, err
	}
	res, err := a.handle(r.Header.Get("X-GitHub-Event"), ev)
	if err != nil {
		return 0, nil, err
	}
	return 202, map[string]string{"result": res}, nil
}

// validSignature reports whether header is the valid HMAC-SHA256 signature of raw under secret.
func validSignature(secret, header string, raw []byte) bool {
	return eq("sha256="+sign(secret, string(raw)), header)
}

// parseEventJSON parses a webhook body as one JSON object, refusing anything else.
func parseEventJSON(raw []byte) (map[string]any, error) {
	var ev map[string]any
	if json.Unmarshal(raw, &ev) != nil {
		return nil, fail(400, "body is not JSON")
	}
	return ev, nil
}

func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }
func str(v any) string         { s, _ := v.(string); return s }

func (a *Server) handle(event string, ev map[string]any) (string, error) {
	instF, _ := obj(ev["installation"])["id"].(float64)
	inst := int64(instF)
	action := str(ev["action"])
	if event == "installation" {
		account := str(obj(obj(ev["installation"])["account"])["login"])
		var err error
		switch action {
		case "created":
			_, err = a.db.Exec("INSERT OR IGNORE INTO installations (id, account, created_at) VALUES (?,?,?)", inst, account, a.Now())
		case "deleted":
			_, err = a.db.Exec("UPDATE installations SET deleted=1, tenant_id=NULL WHERE id=?", inst)
		}
		return "installation " + action, err
	}
	if event != "push" && event != "pull_request" {
		return "ignored", nil
	}
	var x int
	if a.db.QueryRow("SELECT 1 FROM installations WHERE id=? AND deleted=0 AND tenant_id IS NOT NULL", inst).Scan(&x) != nil {
		return "ignored: installation not linked to a paying account", nil
	}
	repo := str(obj(ev["repository"])["full_name"])
	var sha string
	var number any
	if event == "pull_request" {
		if action != "opened" && action != "synchronize" && action != "reopened" {
			return "ignored", nil
		}
		pr := obj(ev["pull_request"])
		sha = str(obj(pr["head"])["sha"])
		if n, ok := pr["number"].(float64); ok {
			number = int64(n)
		}
	} else {
		sha = str(ev["after"])
		if sha == "" || strings.Trim(sha, "0") == "" {
			return "ignored: branch deleted", nil
		}
	}
	if repo == "" || sha == "" {
		return "", fail(400, "event without repository or commit")
	}
	return "queued", a.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("INSERT OR IGNORE INTO repos (installation_id, full_name) VALUES (?,?)", inst, repo); err != nil {
			return err
		}
		var rid int64
		if err := tx.QueryRow("SELECT id FROM repos WHERE installation_id=? AND full_name=?", inst, repo).Scan(&rid); err != nil {
			return err
		}
		_, err := tx.Exec("INSERT OR IGNORE INTO jobs (repo_id, sha, pr, event, created_at) VALUES (?,?,?,?,?)", rid, sha, number, event, a.Now())
		return err
	})
}

// ownedRepo: same answer for "not yours" and "no such repo": no probing.
func (a *Server) ownedRepo(t tenant, full string) (int64, error) {
	var id int64
	err := a.db.QueryRow("SELECT r.id FROM repos r JOIN installations i ON i.id=r.installation_id "+
		"WHERE r.full_name=? AND i.tenant_id=? AND i.deleted=0", full, t.ID).Scan(&id)
	if err != nil {
		return 0, fail(404, "repo not found")
	}
	return id, nil
}

func (a *Server) repos(r *http.Request) (int, any, error) {
	t, err := a.tenant(r)
	if err != nil {
		return 0, nil, err
	}
	rows, err := a.db.Query("SELECT r.full_name, (SELECT total FROM reports WHERE repo_id=r.id ORDER BY id DESC LIMIT 1), "+
		"(SELECT critical_high FROM reports WHERE repo_id=r.id ORDER BY id DESC LIMIT 1), "+
		"(SELECT COUNT(*) FROM jobs WHERE repo_id=r.id AND status='queued') "+
		"FROM repos r JOIN installations i ON i.id=r.installation_id WHERE i.tenant_id=? AND i.deleted=0 ORDER BY r.full_name", t.ID)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var name string
		var holes, ch sql.NullInt64
		var queued int64
		if err := rows.Scan(&name, &holes, &ch, &queued); err != nil {
			return 0, nil, err
		}
		row := map[string]any{"full_name": name, "holes": nil, "critical_high": nil, "queued": queued}
		if holes.Valid {
			row["holes"] = holes.Int64
		}
		if ch.Valid {
			row["critical_high"] = ch.Int64
		}
		out = append(out, row)
	}
	return 200, map[string]any{"repos": out}, rows.Err()
}

func (a *Server) postReport(r *http.Request) (int, any, error) {
	t, err := a.tenant(r)
	if err != nil {
		return 0, nil, err
	}
	var b struct {
		Repo         *string `json:"repo"`
		Sha          *string `json:"sha"`
		Total        *int64  `json:"total"`
		CriticalHigh *int64  `json:"critical_high"`
		Fixable      *int64  `json:"fixable"`
		Markdown     *string `json:"markdown"`
	}
	if err := decode(r, &b); err != nil {
		return 0, nil, err
	}
	switch {
	case b.Repo == nil || !repoRe.MatchString(*b.Repo):
		return 0, nil, fail(422, "repo must be owner/name")
	case b.Sha == nil || !shaRe.MatchString(*b.Sha):
		return 0, nil, fail(422, "sha must be 7-40 lowercase hex characters")
	case b.Total == nil || b.CriticalHigh == nil || b.Fixable == nil || *b.Total < 0 || *b.CriticalHigh < 0 || *b.Fixable < 0:
		return 0, nil, fail(422, "total, critical_high and fixable must be whole numbers >= 0")
	case b.Markdown == nil || len(*b.Markdown) > 200_000:
		return 0, nil, fail(422, "markdown is required (max 200000 characters)")
	}
	rid, err := a.ownedRepo(t, *b.Repo)
	if err != nil {
		return 0, nil, err
	}
	err = a.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("INSERT INTO reports (repo_id, sha, total, critical_high, fixable, body, created_at) VALUES (?,?,?,?,?,?,?)",
			rid, *b.Sha, *b.Total, *b.CriticalHigh, *b.Fixable, *b.Markdown, a.Now()); err != nil {
			return err
		}
		_, err := tx.Exec("UPDATE jobs SET status='done' WHERE repo_id=? AND sha=?", rid, *b.Sha)
		return err
	})
	return 201, map[string]bool{"stored": true}, err
}

func (a *Server) listReports(r *http.Request, full string) (int, any, error) {
	t, err := a.tenant(r)
	if err != nil {
		return 0, nil, err
	}
	rid, err := a.ownedRepo(t, full)
	if err != nil {
		return 0, nil, err
	}
	rows, err := a.db.Query("SELECT sha, total, critical_high, fixable, created_at, body FROM reports WHERE repo_id=? ORDER BY id DESC LIMIT 50", rid)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var sha, body string
		var total, ch, fix, at int64
		if err := rows.Scan(&sha, &total, &ch, &fix, &at, &body); err != nil {
			return 0, nil, err
		}
		out = append(out, map[string]any{"sha": sha, "total": total, "critical_high": ch, "fixable": fix, "created_at": at, "body": body})
	}
	return 200, map[string]any{"reports": out}, rows.Err()
}
