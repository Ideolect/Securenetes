package orchestra

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Role is what a tenant key may do. Each role includes the ones before it. Roles carry no plan: every tenant
// gets every feature (OpenAccess), roles only bound what a key may do inside its own tenant.
type Role string

const (
	RoleViewer   Role = "viewer"   // read runs, agents, events, audit
	RoleOperator Role = "operator" // start and cancel runs, manage schedules
	RoleApprover Role = "approver" // approve or reject destructive steps
	RoleAdmin    Role = "admin"    // keys, enrolment tokens, agents, webhooks
)

var roleRank = map[Role]int{RoleViewer: 1, RoleOperator: 2, RoleApprover: 3, RoleAdmin: 4}

// Allows reports whether r includes need. An unknown role (including "") allows nothing, and an unknown need
// is allowed by nothing.
func (r Role) Allows(need Role) bool { return roleRank[need] > 0 && roleRank[r] >= roleRank[need] }

// KeyPrefix marks an orchestration key (not the billing snk_ key).
const KeyPrefix = "sno_"

// TokenPrefix marks a one-time agent enrolment token.
const TokenPrefix = "snet_"

var (
	nameRe  = regexp.MustCompile(`^[\p{L}\p{N} ._@-]{1,80}$`)
	labelRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._=-]{0,62}$`)
)

// CheckLabels validates agent labels: at most 32, each matching ^[a-z0-9][a-z0-9._=-]{0,62}$.
func CheckLabels(ls []string) error {
	if len(ls) > 32 {
		return fmt.Errorf("at most 32 labels")
	}
	for _, l := range ls {
		if !labelRe.MatchString(l) {
			return fmt.Errorf("label %q: use lower-case letters, digits and . _ = - (up to 63)", l)
		}
	}
	return nil
}

// Principal is who is calling: a tenant key (person or CI) or an agent.
type Principal struct {
	Tenant string
	Role   Role
	Actor  string // "key:<label>" or "agent:<id>"
}

// mustBe refuses a caller without a tenant or below the role an action needs. The engine checks it itself, so
// a transport that forgets the check still cannot let a viewer mint an admin key.
func mustBe(p Principal, need Role) error {
	if p.Tenant == "" || !p.Role.Allows(need) {
		return refuse(403, "SOLUTION: this needs the %s role in your tenant; ask a tenant admin", need)
	}
	return nil
}

// CreateTenant makes a tenant and its first admin key, shown once and stored hashed.
func (e *Engine) CreateTenant(name string) (tenant, key string, err error) {
	if !nameRe.MatchString(name) {
		return "", "", refuse(400, "tenant name: 1 to 80 letters, digits, spaces and . _ @ -")
	}
	tenant, err = newID("tn_")
	if err != nil {
		return "", "", err
	}
	key, err = newID(KeyPrefix)
	if err != nil {
		return "", "", err
	}
	err = e.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("INSERT INTO tenants (id, name, created_at) VALUES (?,?,?)", tenant, name, e.now()); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO keys (hash, tenant_id, role, label, created_at) VALUES (?,?,?,?,?)",
			hashSecret(key), tenant, RoleAdmin, "owner", e.now()); err != nil {
			return err
		}
		return e.audit(tx, tenant, "admin", "tenant.created", tenant, map[string]any{"name": name})
	})
	return tenant, key, err
}

// CreateKey adds a key with a role to the caller's tenant; the key is shown once and stored hashed.
func (e *Engine) CreateKey(p Principal, role Role, label string) (string, error) {
	if err := mustBe(p, RoleAdmin); err != nil {
		return "", err
	}
	if roleRank[role] == 0 {
		return "", refuse(400, "role must be viewer, operator, approver or admin")
	}
	if !nameRe.MatchString(label) {
		return "", refuse(400, "label: 1 to 80 letters, digits, spaces and . _ @ -")
	}
	key, err := newID(KeyPrefix)
	if err != nil {
		return "", err
	}
	return key, e.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("INSERT INTO keys (hash, tenant_id, role, label, created_at) VALUES (?,?,?,?,?)",
			hashSecret(key), p.Tenant, role, label, e.now()); err != nil {
			return err
		}
		return e.audit(tx, p.Tenant, p.Actor, "key.created", label, map[string]any{"role": role})
	})
}

// RevokeKey revokes one of the caller's tenant keys by label. Another tenant's key with the same label is
// never touched: the lookup is scoped to the caller's tenant.
func (e *Engine) RevokeKey(p Principal, label string) error {
	if err := mustBe(p, RoleAdmin); err != nil {
		return err
	}
	return e.tx(func(tx *sql.Tx) error {
		res, err := tx.Exec("UPDATE keys SET revoked=1 WHERE tenant_id=? AND label=? AND revoked=0", p.Tenant, label)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		var admins int
		if err := tx.QueryRow("SELECT COUNT(*) FROM keys WHERE tenant_id=? AND role=? AND revoked=0", p.Tenant, RoleAdmin).
			Scan(&admins); err != nil {
			return err
		}
		if admins == 0 { // the transaction rolls back: a tenant never locks itself out
			return refuse(409, "SOLUTION: create another admin key first; this would revoke the tenant's last admin key")
		}
		return e.audit(tx, p.Tenant, p.Actor, "key.revoked", label, nil)
	})
}

// AuthKey finds the tenant and role of a key; unknown and revoked keys fail.
func (e *Engine) AuthKey(key string) (Principal, error) {
	if !strings.HasPrefix(key, KeyPrefix) {
		return Principal{}, refuse(401, "SOLUTION: send Authorization: Bearer sno_... (an orchestration key)")
	}
	var p Principal
	var label string
	err := e.db.QueryRow("SELECT tenant_id, role, label FROM keys WHERE hash=? AND revoked=0", hashSecret(key)).
		Scan(&p.Tenant, &p.Role, &label)
	if err != nil {
		return Principal{}, refuse(401, "SOLUTION: this key is unknown or revoked; ask a tenant admin for a new one")
	}
	p.Actor = "key:" + label
	return p, nil
}

// CreateEnrollToken makes a one-time token an agent uses to enrol. The token carries the server key's
// fingerprint, so the agent can check it talks to this server before it trusts anything it is sent.
func (e *Engine) CreateEnrollToken(p Principal, labels []string, ttl time.Duration, serverFP string) (string, error) {
	if err := mustBe(p, RoleAdmin); err != nil {
		return "", err
	}
	if err := CheckLabels(labels); err != nil {
		return "", refuse(400, "%v", err)
	}
	if ttl <= 0 || ttl > 24*time.Hour {
		return "", refuse(400, "ttl must be between 1 second and 24 hours")
	}
	if fp, err := hex.DecodeString(serverFP); err != nil || len(fp) != 32 {
		return "", refuse(400, "server fingerprint must be 64 hex characters (SHA-256 of the server public key)")
	}
	secret, err := newID("")
	if err != nil {
		return "", err
	}
	tok := TokenPrefix + secret + "." + serverFP
	return tok, e.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("INSERT INTO enroll_tokens (hash, tenant_id, labels, expires_at) VALUES (?,?,?,?)",
			hashSecret(secret), p.Tenant, joinLabels(labels), e.now()+int64(ttl/time.Second)); err != nil {
			return err
		}
		return e.audit(tx, p.Tenant, p.Actor, "enroll_token.created", "", map[string]any{"labels": labels,
			"ttl_s": int64(ttl / time.Second)})
	})
}

// SplitToken returns a token's secret and the server fingerprint it pins, validating the exact lengths:
// snet_ + 32 hex + "." + 64 hex.
func SplitToken(tok string) (secret, fp string, err error) {
	rest, ok := strings.CutPrefix(tok, TokenPrefix)
	if !ok {
		return "", "", fmt.Errorf("an enrolment token starts with %s", TokenPrefix)
	}
	secret, fp, ok = strings.Cut(rest, ".")
	if !ok || len(secret) != 32 || len(fp) != 64 {
		return "", "", fmt.Errorf("the enrolment token is cut or changed")
	}
	if _, err := hex.DecodeString(secret); err != nil {
		return "", "", fmt.Errorf("the enrolment token is cut or changed")
	}
	if _, err := hex.DecodeString(fp); err != nil {
		return "", "", fmt.Errorf("the enrolment token is cut or changed")
	}
	return secret, fp, nil
}

// AgentInfo is an agent as the tenant sees it.
type AgentInfo struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Labels     []string `json:"labels"`
	EnrolledAt int64    `json:"enrolled_at"`
	LastSeen   int64    `json:"last_seen"`
	Revoked    bool     `json:"revoked"`
}

// Enroll spends a token once and registers the agent's public key. Labels come from the token, so an agent
// cannot give itself labels its admin did not hand out. The spend and the insert are one transaction: two
// agents racing one token produce exactly one enrolment.
func (e *Engine) Enroll(tok, name string, pub ed25519.PublicKey) (AgentInfo, error) {
	secret, _, err := SplitToken(tok)
	if err != nil {
		return AgentInfo{}, refuse(400, "SOLUTION: ask a tenant admin for a new enrolment token; %v", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		return AgentInfo{}, refuse(400, "public_key must be a %d-byte Ed25519 key", ed25519.PublicKeySize)
	}
	if !nameRe.MatchString(name) {
		return AgentInfo{}, refuse(400, "agent name: 1 to 80 letters, digits, spaces and . _ @ -")
	}
	id, err := newID("ag_")
	if err != nil {
		return AgentInfo{}, err
	}
	a := AgentInfo{ID: id, Name: name, EnrolledAt: e.now(), LastSeen: e.now()}
	err = e.tx(func(tx *sql.Tx) error {
		var tenant, labels string
		var exp int64
		var used sql.NullInt64
		err := tx.QueryRow("SELECT tenant_id, labels, expires_at, used_at FROM enroll_tokens WHERE hash=?", hashSecret(secret)).
			Scan(&tenant, &labels, &exp, &used)
		if err != nil || used.Valid || exp < e.now() {
			return refuse(401, "SOLUTION: ask a tenant admin for a new enrolment token; this one is unknown, used or expired")
		}
		if _, err := tx.Exec("UPDATE enroll_tokens SET used_at=? WHERE hash=?", e.now(), hashSecret(secret)); err != nil {
			return err
		}
		a.Labels = splitLabels(labels)
		if _, err := tx.Exec("INSERT INTO agents (id, tenant_id, name, public_key, labels, enrolled_at, last_seen) VALUES (?,?,?,?,?,?,?)",
			a.ID, tenant, name, []byte(pub), labels, a.EnrolledAt, a.LastSeen); err != nil {
			if strings.Contains(err.Error(), "UNIQUE constraint failed: agents.public_key") {
				return refuse(409, "this public key is already enrolled")
			}
			return err
		}
		if err := e.event(tx, tenant, "agent.enrolled", map[string]any{"agent_id": a.ID, "name": name, "labels": a.Labels}); err != nil {
			return err
		}
		return e.audit(tx, tenant, "agent:"+a.ID, "agent.enrolled", a.ID, map[string]any{"name": name, "labels": a.Labels})
	})
	return a, err
}

// agentKey returns an agent's tenant, public key and labels; revoked agents fail.
func (e *Engine) agentKey(id string) (tenant string, pub ed25519.PublicKey, labels []string, err error) {
	var ls string
	var revoked int
	var k []byte
	err = e.db.QueryRow("SELECT tenant_id, public_key, labels, revoked FROM agents WHERE id=?", id).Scan(&tenant, &k, &ls, &revoked)
	if err != nil || revoked != 0 {
		return "", nil, nil, refuse(401, "SOLUTION: enrol this agent again; it is unknown or revoked")
	}
	return tenant, ed25519.PublicKey(k), splitLabels(ls), nil
}

// useNonce records an agent request's nonce once and updates last_seen; a replay inside the window fails.
// Expired nonces are pruned in the same transaction.
func (e *Engine) useNonce(agent, nonce string, ttl time.Duration) error {
	if nonce == "" {
		return refuse(401, "SOLUTION: an agent request needs a nonce")
	}
	return e.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM agent_nonces WHERE expires_at<?", e.now()); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO agent_nonces (agent_id, nonce, expires_at) VALUES (?,?,?)", agent, nonce,
			e.now()+int64(ttl/time.Second)); err != nil {
			return refuse(401, "this request was already seen (replay refused)")
		}
		_, err := tx.Exec("UPDATE agents SET last_seen=? WHERE id=?", e.now(), agent)
		return err
	})
}

// Agents lists a tenant's agents.
func (e *Engine) Agents(tenant string) ([]AgentInfo, error) {
	rows, err := e.db.Query("SELECT id, name, labels, enrolled_at, last_seen, revoked FROM agents WHERE tenant_id=? ORDER BY enrolled_at", tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentInfo{}
	for rows.Next() {
		var a AgentInfo
		var ls string
		var rev int
		if err := rows.Scan(&a.ID, &a.Name, &ls, &a.EnrolledAt, &a.LastSeen, &rev); err != nil {
			return nil, err
		}
		a.Labels, a.Revoked = splitLabels(ls), rev != 0
		out = append(out, a)
	}
	return out, rows.Err()
}

// RevokeAgent stops an agent at once; any task it holds is queued again for another agent. Until T02 adds
// tasks there is nothing to re-queue (the held-task sweep below reads the empty tasks table), and T02 wires
// finishTask in.
func (e *Engine) RevokeAgent(p Principal, id string) error {
	if err := mustBe(p, RoleAdmin); err != nil {
		return err
	}
	return e.tx(func(tx *sql.Tx) error {
		res, err := tx.Exec("UPDATE agents SET revoked=1 WHERE id=? AND tenant_id=? AND revoked=0", id, p.Tenant)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		rows, err := tx.Query("SELECT id FROM tasks WHERE agent_id=? AND state='leased'", id)
		if err != nil {
			return err
		}
		var held []string
		for rows.Next() {
			var t string
			if err := rows.Scan(&t); err != nil {
				rows.Close()
				return err
			}
			held = append(held, t)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		// Re-queueing held tasks lands with the run engine (T02 wires finishTask here): until then no task
		// can be leased, so held is always empty and the count below is the audit's record of that.
		if err := e.event(tx, p.Tenant, "agent.revoked", map[string]any{"agent_id": id}); err != nil {
			return err
		}
		return e.audit(tx, p.Tenant, p.Actor, "agent.revoked", id, map[string]any{"requeued_tasks": len(held)})
	})
}
