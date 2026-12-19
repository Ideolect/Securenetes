package orchestra

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// Event is one change, in the order it was committed.
type Event struct {
	Seq       int64           `json:"seq"`
	Type      string          `json:"type"`
	Data      json.RawMessage `json:"data"`
	CreatedAt int64           `json:"created_at"`
}

// EventTypes are every type the plane emits; webhooks may subscribe to these (or to "*").
var EventTypes = []string{
	"agent.enrolled", "agent.revoked",
	"run.created", "run.waiting_approval", "run.succeeded", "run.failed", "run.cancelled",
	"task.queued", "task.leased", "task.succeeded", "task.failed", "task.retry",
	"approval.requested", "approval.decided", "approval.expired",
	"schedule.fired",
}

func knownType(t string) bool {
	for _, k := range EventTypes {
		if k == t {
			return true
		}
	}
	return false
}

// event appends an event in the caller's transaction and queues it for every webhook that wants it.
func (e *Engine) event(tx *sql.Tx, tenant, typ string, data map[string]any) error {
	if !knownType(typ) {
		return fmt.Errorf("internal: unknown event type %q", typ)
	}
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	now := e.now()
	res, err := tx.Exec("INSERT INTO events (tenant_id, type, data, created_at) VALUES (?,?,?,?)", tenant, typ, string(b), now)
	if err != nil {
		return err
	}
	seq, err := res.LastInsertId()
	if err != nil {
		return err
	}
	rows, err := tx.Query("SELECT id, types FROM webhooks WHERE tenant_id=?", tenant)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id, types string
		if err := rows.Scan(&id, &types); err != nil {
			rows.Close()
			return err
		}
		for _, t := range splitLabels(types) {
			if t == "*" || t == typ {
				ids = append(ids, id)
				break
			}
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := tx.Exec("INSERT INTO deliveries (webhook_id, event_seq, state, next_at) VALUES (?,?, 'pending', ?)",
			id, seq, now); err != nil {
			return err
		}
	}
	return nil
}

// Events returns a tenant's events after seq, oldest first.
func (e *Engine) Events(tenant string, after int64, limit int) ([]Event, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	rows, err := e.db.Query("SELECT seq, type, data, created_at FROM events WHERE tenant_id=? AND seq>? ORDER BY seq LIMIT ?",
		tenant, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var ev Event
		var data string
		if err := rows.Scan(&ev.Seq, &ev.Type, &data, &ev.CreatedAt); err != nil {
			return nil, err
		}
		ev.Data = json.RawMessage(data)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func auditHash(prev string, tenant, actor, action, target, detail string, at int64) string {
	h := sha256.New()
	for _, f := range []string{prev, tenant, actor, action, target, detail, fmt.Sprint(at)} {
		fmt.Fprintf(h, "%d:%s|", len(f), f) // length-prefixed: no two field lists hash the same
	}
	return hex.EncodeToString(h.Sum(nil))
}

// audit appends one action to the hash chain in the caller's transaction (immediate transactions serialise it).
func (e *Engine) audit(tx *sql.Tx, tenant, actor, action, target string, detail any) error {
	b, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	var prev string
	err = tx.QueryRow("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").Scan(&prev)
	if err == sql.ErrNoRows {
		prev = strings.Repeat("0", 64)
	} else if err != nil {
		return err
	}
	at := e.now()
	_, err = tx.Exec("INSERT INTO audit (tenant_id, actor, action, target, detail, created_at, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?)",
		tenant, actor, action, target, string(b), at, prev, auditHash(prev, tenant, actor, action, target, string(b), at))
	return err
}

// AuditEntry is one line of the audit log.
type AuditEntry struct {
	Seq       int64           `json:"seq"`
	Actor     string          `json:"actor"`
	Action    string          `json:"action"`
	Target    string          `json:"target"`
	Detail    json.RawMessage `json:"detail"`
	CreatedAt int64           `json:"created_at"`
	Hash      string          `json:"hash"`
}

// Audit returns a tenant's audit lines after seq.
func (e *Engine) Audit(tenant string, after int64, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	rows, err := e.db.Query("SELECT seq, actor, action, target, detail, created_at, hash FROM audit WHERE tenant_id=? AND seq>? "+
		"ORDER BY seq LIMIT ?", tenant, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var a AuditEntry
		var d string
		if err := rows.Scan(&a.Seq, &a.Actor, &a.Action, &a.Target, &d, &a.CreatedAt, &a.Hash); err != nil {
			return nil, err
		}
		a.Detail = json.RawMessage(d)
		out = append(out, a)
	}
	return out, rows.Err()
}

// VerifyAudit walks the whole chain: every line must hash to what it says and point at the line before it.
// It returns the number of lines checked, or the first sequence number that was changed, removed or inserted.
func (e *Engine) VerifyAudit() (int64, error) {
	rows, err := e.db.Query("SELECT seq, tenant_id, actor, action, target, detail, created_at, prev_hash, hash FROM audit ORDER BY seq")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	prev := strings.Repeat("0", 64)
	var n int64
	for rows.Next() {
		var seq, at int64
		var tenant, actor, action, target, detail, ph, h string
		if err := rows.Scan(&seq, &tenant, &actor, &action, &target, &detail, &at, &ph, &h); err != nil {
			return n, err
		}
		if ph != prev {
			return n, fmt.Errorf("audit line %d does not follow the line before it (a line was removed or inserted)", seq)
		}
		if auditHash(ph, tenant, actor, action, target, detail, at) != h {
			return n, fmt.Errorf("audit line %d was changed after it was written", seq)
		}
		prev = h
		n++
	}
	return n, rows.Err()
}
