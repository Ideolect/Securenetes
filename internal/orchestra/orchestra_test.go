package orchestra

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func tempEngine(t *testing.T) (*Engine, string, *clock) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "orchestra.db")
	e, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	e.Now = c.now
	return e, path, c
}

func statusOf(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

func fp64() string { return strings.Repeat("ab", 32) }

func mustAuth(t *testing.T, e *Engine, key string) Principal {
	t.Helper()
	p, err := e.AuthKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func enrollOne(t *testing.T, e *Engine, p Principal, labels []string) AgentInfo {
	t.Helper()
	tok, err := e.CreateEnrollToken(p, labels, time.Hour, fp64())
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a, err := e.Enroll(tok, "agent-1", pub)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestOpenRefusesEmptyPath(t *testing.T) {
	if _, err := Open(""); err == nil {
		t.Fatal("empty path opened")
	}
}

func TestStoreReopenKeepsData(t *testing.T) {
	e, path, _ := tempEngine(t)
	tenant, key, err := e.CreateTenant("acme")
	if err != nil {
		t.Fatal(err)
	}
	p := mustAuth(t, e, key)
	agent := enrollOne(t, e, p, []string{"edge"})
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	e2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer e2.Close()
	p2 := mustAuth(t, e2, key)
	if p2.Tenant != tenant {
		t.Fatalf("tenant after reopen = %q, want %q", p2.Tenant, tenant)
	}
	agents, err := e2.Agents(tenant)
	if err != nil || len(agents) != 1 || agents[0].ID != agent.ID {
		t.Fatalf("agents after reopen: %v %+v", err, agents)
	}
}

func TestStoreNewerVersionRefused(t *testing.T) {
	e, path, _ := tempEngine(t)
	if _, err := e.db.Exec("INSERT INTO schema_migrations (version, applied_at) VALUES (999, 1)"); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := Open(path)
	if err == nil || !strings.Contains(err.Error(), "999") || !strings.Contains(err.Error(), "knows 1") {
		t.Fatalf("newer store: err = %v, want both versions named", err)
	}
}

func TestTokenSingleUseConcurrent(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, err := e.CreateTenant("race")
	if err != nil {
		t.Fatal(err)
	}
	p := mustAuth(t, e, key)
	tok, err := e.CreateEnrollToken(p, []string{"edge"}, time.Hour, fp64())
	if err != nil {
		t.Fatal(err)
	}
	const n = 16
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins, denied := 0, 0
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			pub, _, _ := ed25519.GenerateKey(rand.Reader)
			_, err := e.Enroll(tok, fmt.Sprintf("agent-%d", i), pub)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				wins++
			case statusOf(err) == 401:
				denied++
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 || denied != n-1 {
		t.Fatalf("wins %d denied %d, want exactly 1 win and %d denied", wins, denied, n-1)
	}
}

func TestTokenExpired(t *testing.T) {
	e, _, c := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	tok, err := e.CreateEnrollToken(p, nil, time.Hour, fp64())
	if err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(2 * time.Hour)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := e.Enroll(tok, "late", pub); statusOf(err) != 401 {
		t.Fatalf("expired token: err = %v, want 401", err)
	}
}

func TestSplitTokenValidation(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	if _, err := e.CreateEnrollToken(p, nil, time.Millisecond, fp64()); statusOf(err) != 400 {
		t.Fatalf("sub-second token TTL: err=%v, want 400", err)
	}
	upperFP := strings.ToUpper(fp64())
	upperToken, err := e.CreateEnrollToken(p, nil, time.Hour, upperFP)
	if err != nil {
		t.Fatal(err)
	}
	if _, gotFP, err := SplitToken(upperToken); err != nil || gotFP != fp64() {
		t.Fatalf("fingerprint canonicalization: got %q err=%v, want lowercase", gotFP, err)
	}
	tok, err := e.CreateEnrollToken(p, nil, time.Hour, fp64())
	if err != nil {
		t.Fatal(err)
	}
	secret, fp, err := SplitToken(tok)
	if err != nil || len(secret) != 32 || fp != fp64() {
		t.Fatalf("round trip: secret %q fp %q err %v", secret, fp, err)
	}
	for _, bad := range []string{
		"",
		"nope",
		"snet_short." + fp64(),
		"snet_" + strings.Repeat("a", 31) + "." + fp64(),
		"snet_" + strings.Repeat("a", 32) + "." + strings.Repeat("b", 63),
		"snet_" + strings.Repeat("a", 32) + "." + strings.Repeat("b", 65),
		"snet_" + strings.Repeat("z", 32) + "." + fp64(),
		"snet_" + strings.Repeat("a", 32) + "." + strings.Repeat("z", 64),
		"snet_" + strings.Repeat("a", 32) + fp64(), // no dot
	} {
		if _, _, err := SplitToken(bad); err == nil {
			t.Errorf("SplitToken(%q) accepted", bad)
		}
	}
}

func TestKeyRevokedBetweenRequests(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, adminKey, _ := e.CreateTenant("acme")
	admin := mustAuth(t, e, adminKey)
	key, err := e.CreateKey(admin, RoleViewer, "ci")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.AuthKey(key); err != nil {
		t.Fatalf("fresh key refused: %v", err)
	}
	if err := e.RevokeKey(admin, "ci"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.AuthKey(key); statusOf(err) != 401 {
		t.Fatalf("revoked key: err = %v, want 401", err)
	}
}

func TestUnknownRolesRefused(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, adminKey, _ := e.CreateTenant("acme")
	admin := mustAuth(t, e, adminKey)
	for _, r := range []Role{"", "root", "superuser"} {
		if _, err := e.CreateKey(admin, r, "x"); statusOf(err) != 400 {
			t.Errorf("role %q: err = %v, want 400", r, err)
		}
	}
	if Role("").Allows(RoleViewer) || Role("root").Allows(RoleViewer) {
		t.Error("unknown role allows viewer")
	}
	if RoleViewer.Allows(RoleAdmin) || RoleViewer.Allows(Role("")) {
		t.Error("viewer allows admin or unknown need")
	}
	if !RoleAdmin.Allows(RoleApprover) || !RoleApprover.Allows(RoleOperator) || !RoleOperator.Allows(RoleViewer) {
		t.Error("role ladder broken")
	}
}

func TestNonceReplayAndExpiry(t *testing.T) {
	e, _, c := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	a := enrollOne(t, e, p, nil)
	if err := e.useNonce(a.ID, "nonce-1", 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := e.useNonce(a.ID, "nonce-1", 10*time.Minute); statusOf(err) != 401 {
		t.Fatalf("replay: err = %v, want 401", err)
	}
	c.t = c.t.Add(11 * time.Minute)
	if err := e.useNonce(a.ID, "nonce-1", 10*time.Minute); err != nil {
		t.Fatalf("same nonce after expiry+prune refused: %v", err)
	}
	agents, err := e.Agents(p.Tenant)
	if err != nil || len(agents) != 1 || agents[0].LastSeen != c.t.Unix() {
		t.Fatalf("last_seen not updated: %v %+v", err, agents)
	}
}

func TestTenantIsolation(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, keyA, _ := e.CreateTenant("tenant-a")
	_, keyB, _ := e.CreateTenant("tenant-b")
	pA, pB := mustAuth(t, e, keyA), mustAuth(t, e, keyB)
	agentA := enrollOne(t, e, pA, nil)
	agentB := enrollOne(t, e, pB, nil)

	listA, err := e.Agents(pA.Tenant)
	if err != nil || len(listA) != 1 || listA[0].ID != agentA.ID {
		t.Fatalf("A agents: %v %+v", err, listA)
	}
	if err := e.RevokeAgent(pA, agentB.ID); err != ErrNotFound {
		t.Fatalf("A revoking B's agent: err = %v, want ErrNotFound", err)
	}
	if err := e.RevokeAgent(pA, agentA.ID); err != nil {
		t.Fatalf("A revoking its own agent: %v", err)
	}
	listB, _ := e.Agents(pB.Tenant)
	if len(listB) != 1 || listB[0].Revoked {
		t.Fatalf("B's agent touched by A: %+v", listB)
	}
	// Same key label in both tenants: revoking A's leaves B's working.
	if _, err := e.CreateKey(pA, RoleViewer, "shared"); err != nil {
		t.Fatal(err)
	}
	keyBShared, err := e.CreateKey(pB, RoleViewer, "shared")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.RevokeKey(pA, "shared"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.AuthKey(keyBShared); err != nil {
		t.Fatalf("B's key revoked by A: %v", err)
	}
}

func TestNoSecretInErrorsOrAudit(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, adminKey, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, adminKey)
	key, err := e.CreateKey(p, RoleOperator, "ci")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := e.CreateEnrollToken(p, []string{"edge"}, time.Hour, fp64())
	if err != nil {
		t.Fatal(err)
	}
	secret, _, _ := SplitToken(tok)
	a := enrollOne(t, e, p, nil)

	var surfaces []string
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := e.Enroll(tok, "again", pub); err != nil { // already used
		surfaces = append(surfaces, err.Error())
	}
	if _, err := e.Enroll("snet_garbage", "x", pub); err != nil {
		surfaces = append(surfaces, err.Error())
	}
	if _, err := e.AuthKey("sno_nope"); err != nil {
		surfaces = append(surfaces, err.Error())
	}
	if err := e.RevokeKey(p, "ci"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.AuthKey(key); err != nil {
		surfaces = append(surfaces, err.Error())
	}
	audit, err := e.Audit(p.Tenant, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range audit {
		surfaces = append(surfaces, line.Actor, line.Action, line.Target, string(line.Detail))
	}
	events, err := e.Events(p.Tenant, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		surfaces = append(surfaces, string(ev.Data))
	}
	_ = a
	for _, secret := range []string{adminKey, key, tok, secret} {
		for _, s := range surfaces {
			if strings.Contains(s, secret) {
				t.Fatalf("secret %q... leaked into %q", secret[:12], s)
			}
		}
	}
}

func TestDuplicatePubkey409(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	tok1, _ := e.CreateEnrollToken(p, nil, time.Hour, fp64())
	if _, err := e.Enroll(tok1, "first", pub); err != nil {
		t.Fatal(err)
	}
	tok2, _ := e.CreateEnrollToken(p, nil, time.Hour, fp64())
	if _, err := e.Enroll(tok2, "second", pub); statusOf(err) != 409 {
		t.Fatalf("duplicate pubkey: err = %v, want 409", err)
	}
}

func TestLabelsAndNamesValidation(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	many := make([]string, 33)
	for i := range many {
		many[i] = fmt.Sprintf("l%d", i)
	}
	for _, tc := range []struct {
		labels []string
		ttl    time.Duration
		fp     string
	}{
		{many, time.Hour, fp64()},
		{[]string{"Bad"}, time.Hour, fp64()},
		{[]string{"-bad"}, time.Hour, fp64()},
		{[]string{"has space"}, time.Hour, fp64()},
		{nil, 0, fp64()},
		{nil, 25 * time.Hour, fp64()},
		{nil, time.Hour, "abc"},
	} {
		if _, err := e.CreateEnrollToken(p, tc.labels, tc.ttl, tc.fp); statusOf(err) != 400 {
			t.Errorf("labels=%v ttl=%v fp=%q: err = %v, want 400", tc.labels, tc.ttl, tc.fp, err)
		}
	}
	if _, err := e.CreateEnrollToken(p, []string{"ok.label_1=x"}, time.Hour, fp64()); err != nil {
		t.Fatalf("valid label refused: %v", err)
	}
	if _, _, err := e.CreateTenant(strings.Repeat("x", 81)); statusOf(err) != 400 {
		t.Errorf("81-char tenant name: err = %v, want 400", err)
	}
	tok, _ := e.CreateEnrollToken(p, nil, time.Hour, fp64())
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := e.Enroll(tok, "bad/name", pub); statusOf(err) != 400 {
		t.Errorf("agent name with slash: err = %v, want 400", err)
	}
}

func TestAuditChainVerifies(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	a := enrollOne(t, e, p, nil)
	if err := e.RevokeAgent(p, a.ID); err != nil {
		t.Fatal(err)
	}
	n, err := e.VerifyAudit()
	if err != nil || n < 4 {
		t.Fatalf("verify: n=%d err=%v, want >=4 lines clean", n, err)
	}
}

func TestChangedWaker(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	ch := e.Changed() // taken BEFORE the write, per the waker contract
	if _, err := e.CreateKey(p, RoleViewer, "ci"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal("Changed() did not fire after a commit")
	}
}

func TestEnrollLabelsFromToken(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	a := enrollOne(t, e, p, []string{"edge", "linux"})
	if !reflect.DeepEqual(a.Labels, []string{"edge", "linux"}) {
		t.Fatalf("labels = %v, want token labels", a.Labels)
	}
	list, _ := e.Agents(p.Tenant)
	if len(list) != 1 || !reflect.DeepEqual(list[0].Labels, a.Labels) {
		t.Fatalf("listed labels differ: %+v", list)
	}
}

func TestAgentKeyReturnsTenantAndRefusesRevoked(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	tok, err := e.CreateEnrollToken(p, []string{"edge"}, time.Hour, fp64())
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a, err := e.Enroll(tok, "agent-1", pub)
	if err != nil {
		t.Fatal(err)
	}
	tenant, gotPub, labels, err := e.agentKey(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if tenant != p.Tenant || string(gotPub) != string(pub) || !reflect.DeepEqual(labels, []string{"edge"}) {
		t.Fatalf("agentKey = %q %q %v, want tenant/pubkey/[edge]", tenant, gotPub, labels)
	}
	if _, _, _, err := e.agentKey("ag_nope"); statusOf(err) != 401 {
		t.Fatalf("unknown agent: err = %v, want 401", err)
	}
	if err := e.RevokeAgent(p, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := e.agentKey(a.ID); statusOf(err) != 401 {
		t.Fatalf("revoked agent: err = %v, want 401", err)
	}
}

func TestKeyStoredHashed(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	var stored string
	if err := e.db.QueryRow("SELECT hash FROM keys WHERE label='owner'").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == key || stored != hashSecret(key) {
		t.Fatalf("key stored as %q, want only its SHA-256", stored)
	}
}

// The engine itself refuses key, token and agent management below admin, so no transport can forget the check:
// a viewer, operator or approver cannot mint a key (an admin one least of all), hand out tokens or revoke agents.
func TestAdminActionsNeedTheAdminRole(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, adminKey, _ := e.CreateTenant("acme")
	admin := mustAuth(t, e, adminKey)
	fp := strings.Repeat("ab", 32)
	for _, r := range []Role{RoleViewer, RoleOperator, RoleApprover} {
		k, err := e.CreateKey(admin, r, "k-"+string(r))
		if err != nil {
			t.Fatal(err)
		}
		p := mustAuth(t, e, k)
		if _, err := e.CreateKey(p, RoleAdmin, "escalate"); statusOf(err) != 403 {
			t.Errorf("%s minted an admin key: err = %v, want 403", r, err)
		}
		if _, err := e.CreateKey(p, RoleViewer, "side"); statusOf(err) != 403 {
			t.Errorf("%s minted a key: err = %v, want 403", r, err)
		}
		if err := e.RevokeKey(p, "owner"); statusOf(err) != 403 {
			t.Errorf("%s revoked the owner key: err = %v, want 403", r, err)
		}
		if _, err := e.CreateEnrollToken(p, nil, time.Hour, fp); statusOf(err) != 403 {
			t.Errorf("%s made an enrolment token: err = %v, want 403", r, err)
		}
		if err := e.RevokeAgent(p, "ag_x"); statusOf(err) != 403 {
			t.Errorf("%s reached agent revocation: err = %v, want 403", r, err)
		}
	}
	if _, err := e.CreateKey(Principal{Role: RoleAdmin, Actor: "key:x"}, RoleViewer, "no-tenant"); statusOf(err) != 403 {
		t.Errorf("a principal with no tenant minted a key: err = %v, want 403", err)
	}
	if _, err := e.AuthKey(adminKey); err != nil {
		t.Fatalf("the owner key must still work: %v", err)
	}
}

// Revoking the tenant's last admin key is refused and changes nothing; with a second admin it goes through.
func TestLastAdminKeyCannotBeRevoked(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, adminKey, _ := e.CreateTenant("acme")
	admin := mustAuth(t, e, adminKey)
	if err := e.RevokeKey(admin, "owner"); statusOf(err) != 409 {
		t.Fatalf("last admin revoked: err = %v, want 409", err)
	}
	if _, err := e.AuthKey(adminKey); err != nil {
		t.Fatalf("refused revoke still revoked the key: %v", err)
	}
	if _, err := e.CreateKey(admin, RoleAdmin, "second"); err != nil {
		t.Fatal(err)
	}
	if err := e.RevokeKey(admin, "owner"); err != nil {
		t.Fatalf("revoke with a second admin: %v", err)
	}
	if _, err := e.AuthKey(adminKey); statusOf(err) != 401 {
		t.Fatalf("revoked key still works: %v", err)
	}
}

func TestHealRunEndToEnd(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	agent := enrollOne(t, e, p, nil)
	raw := json.RawMessage(`{"paths":["/srv/app"]}`)
	run, created, err := e.CreateRun(p, "heal", raw, "heal-1")
	if err != nil || !created {
		t.Fatalf("create heal: created=%v err=%v", created, err)
	}
	task, err := e.Claim(agent.ID)
	if err != nil || task == nil {
		t.Fatalf("claim prove: task=%+v err=%v", task, err)
	}
	if err := e.Complete(agent.ID, task.ID, Outcome{ExitCode: 0, Output: json.RawMessage(`{"mirror_passed":true}`)}); err != nil {
		t.Fatalf("complete prove: %v", err)
	}
	got, err := e.GetRun(p, run.ID)
	if err != nil || got.State != "waiting_approval" {
		t.Fatalf("run after prove: %+v err=%v", got, err)
	}
	approvals, err := e.ListApprovals(p, "pending")
	if err != nil || len(approvals) != 1 {
		t.Fatalf("pending approvals: %+v err=%v", approvals, err)
	}
	if err := e.Decide(p, approvals[0].ID, true, "approved"); err != nil {
		t.Fatalf("approve: %v", err)
	}
	apply, err := e.Claim(agent.ID)
	if err != nil || apply == nil {
		t.Fatalf("claim apply: task=%+v err=%v", apply, err)
	}
	if err := e.Complete(agent.ID, apply.ID, Outcome{ExitCode: 0, Output: json.RawMessage(`{"applied":true}`)}); err != nil {
		t.Fatalf("complete apply: %v", err)
	}
	got, err = e.GetRun(p, run.ID)
	if err != nil || got.State != "succeeded" {
		t.Fatalf("final run: %+v err=%v", got, err)
	}
	again, created, err := e.CreateRun(p, "heal", raw, "heal-1")
	if err != nil || created || again.ID != run.ID {
		t.Fatalf("idem result: run=%+v created=%v err=%v", again, created, err)
	}
}

func TestHealGateFailureCreatesNoApproval(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	agent := enrollOne(t, e, p, nil)
	run, _, err := e.CreateRun(p, "heal", json.RawMessage(`{"paths":["/srv/app"]}`), "")
	if err != nil {
		t.Fatal(err)
	}
	task, _ := e.Claim(agent.ID)
	if err := e.Complete(agent.ID, task.ID, Outcome{ExitCode: 0, Output: json.RawMessage(`{"mirror_passed":false}`)}); err != nil {
		t.Fatalf("complete: %v", err)
	}
	got, _ := e.GetRun(p, run.ID)
	if got.State != "failed" {
		t.Fatalf("gate run state=%q, want failed", got.State)
	}
	approvals, _ := e.ListApprovals(p, "pending")
	if len(approvals) != 0 {
		t.Fatalf("approval created after failed mirror: %+v", approvals)
	}
}

func TestRespondProdRejected(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	_, _, err := e.CreateRun(p, "respond", json.RawMessage(`{"paths":["/srv/app"],"compromised":["Pod/default/app"],"twin_context":"my-PROD-ctx"}`), "")
	if err == nil {
		t.Fatal("respond accepted a prod twin context")
	}
}

func TestConcurrentClaimsLeaseOnce(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	agent := enrollOne(t, e, p, nil)
	for i := 0; i < 5; i++ {
		if _, _, err := e.CreateRun(p, "check", json.RawMessage(`{"paths":["/srv/app"]}`), fmt.Sprintf("check-%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	results := make(chan *Task, 20)
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			task, err := e.Claim(agent.ID)
			results <- task
			errs <- err
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	seen := map[string]bool{}
	for task := range results {
		if task != nil {
			if seen[task.ID] {
				t.Fatalf("task %s leased twice", task.ID)
			}
			seen[task.ID] = true
		}
	}
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent claim: %v", err)
		}
	}
	if len(seen) != 5 {
		t.Fatalf("leased %d tasks, want 5", len(seen))
	}
}

func TestLeaseReaperRetriesThenFails(t *testing.T) {
	e, _, c := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	agent := enrollOne(t, e, p, nil)
	_, _, err := e.CreateRun(p, "check", json.RawMessage(`{"paths":["/srv/app"]}`), "")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = e.Claim(agent.ID)
	c.t = c.t.Add(61 * time.Second)
	if err := e.Reap(); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(11 * time.Second)
	retry, err := e.Claim(agent.ID)
	if err != nil || retry == nil || retry.Attempt != 2 {
		t.Fatalf("attempt 2 claim: %+v err=%v", retry, err)
	}
	c.t = c.t.Add(61 * time.Second)
	if err := e.Reap(); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(21 * time.Second)
	retry, err = e.Claim(agent.ID)
	if err != nil || retry == nil || retry.Attempt != 3 {
		t.Fatalf("attempt 3 claim: %+v err=%v", retry, err)
	}
	c.t = c.t.Add(61 * time.Second)
	if err := e.Reap(); err != nil {
		t.Fatal(err)
	}
	got, err := e.GetRun(p, retry.RunID)
	if err != nil || got.State != "failed" {
		t.Fatalf("run after max attempts: %+v err=%v", got, err)
	}
}

func TestCancelWaitingApproval(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	agent := enrollOne(t, e, p, nil)
	run, _, err := e.CreateRun(p, "heal", json.RawMessage(`{"paths":["/srv/app"]}`), "")
	if err != nil {
		t.Fatal(err)
	}
	task, _ := e.Claim(agent.ID)
	if err := e.Complete(agent.ID, task.ID, Outcome{ExitCode: 0, Output: json.RawMessage(`{"mirror_passed":true}`)}); err != nil {
		t.Fatal(err)
	}
	if err := e.Cancel(p, run.ID); err != nil {
		t.Fatal(err)
	}
	got, _ := e.GetRun(p, run.ID)
	if got.State != "cancelled" {
		t.Fatalf("cancelled state=%q", got.State)
	}
	approvals, _ := e.ListApprovals(p, "cancelled")
	if len(approvals) != 1 {
		t.Fatalf("cancelled approvals=%+v", approvals)
	}
}

func TestOutcomeSizeRefused(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	agent := enrollOne(t, e, p, nil)
	_, _, _ = e.CreateRun(p, "check", json.RawMessage(`{"paths":["/srv/app"]}`), "")
	task, _ := e.Claim(agent.ID)
	err := e.Complete(agent.ID, task.ID, Outcome{Output: make([]byte, (4<<20)+1)})
	if statusOf(err) != 413 {
		t.Fatalf("large output: err=%v, want 413", err)
	}
}

func TestRunParametersFailClosed(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{"option-like path", `{"paths":["--help"]}`},
		{"newline in path", "{\"paths\":[\"/srv/app\\n--online\"]}"},
		{"unknown field", `{"paths":["/srv/app"],"extra":true}`},
		{"too many paths", `{"paths":[` + strings.TrimSuffix(strings.Repeat(`"/srv/app",`, 65), ",") + `]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, _, _ := tempEngine(t)
			_, key, err := e.CreateTenant("acme")
			if err != nil {
				t.Fatal(err)
			}
			p := mustAuth(t, e, key)
			if _, _, err := e.CreateRun(p, "check", json.RawMessage(tt.raw), ""); statusOf(err) != 400 {
				t.Fatalf("CreateRun error = %v, want 400", err)
			}
		})
	}
}

func TestMalformedGateOutputFailsRunWithoutApproval(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	a := enrollOne(t, e, p, nil)
	run, _, err := e.CreateRun(p, "heal", json.RawMessage(`{"paths":["/srv/app"]}`), "")
	if err != nil {
		t.Fatal(err)
	}
	task, err := e.Claim(a.ID)
	if err != nil || task == nil {
		t.Fatalf("claim: task=%+v err=%v", task, err)
	}
	if err := e.Complete(a.ID, task.ID, Outcome{ExitCode: 0, Output: json.RawMessage(`not-json`)}); err != nil {
		t.Fatalf("malformed gate output should fail the run, not the request: %v", err)
	}
	got, err := e.GetRun(p, run.ID)
	if err != nil || got.State != "failed" || !strings.Contains(got.Error, "gate mirror_passed not true") {
		t.Fatalf("run after malformed gate: %+v err=%v", got, err)
	}
	approvals, err := e.ListApprovals(p, "pending")
	if err != nil || len(approvals) != 0 {
		t.Fatalf("approvals after malformed gate: %+v err=%v", approvals, err)
	}
}

func TestExpiredLeaseRejectsHeartbeatAndComplete(t *testing.T) {
	e, _, c := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	a := enrollOne(t, e, p, nil)
	run, _, err := e.CreateRun(p, "check", json.RawMessage(`{"paths":["/srv/app"]}`), "")
	if err != nil {
		t.Fatal(err)
	}
	task, err := e.Claim(a.ID)
	if err != nil || task == nil {
		t.Fatalf("claim: task=%+v err=%v", task, err)
	}
	c.t = c.t.Add(61 * time.Second)
	if _, err := e.Heartbeat(a.ID, task.ID); statusOf(err) != 409 {
		t.Fatalf("expired heartbeat error = %v, want 409", err)
	}
	if err := e.Complete(a.ID, task.ID, Outcome{ExitCode: 0}); statusOf(err) != 409 {
		t.Fatalf("expired completion error = %v, want 409", err)
	}
	if err := e.Reap(); err != nil {
		t.Fatal(err)
	}
	got, err := e.GetRun(p, run.ID)
	if err != nil || got.State != "running" {
		t.Fatalf("run changed before retry is exhausted: %+v err=%v", got, err)
	}
}

func TestClockMovingBackDoesNotShortenLease(t *testing.T) {
	e, _, c := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	a := enrollOne(t, e, p, nil)
	_, _, err := e.CreateRun(p, "check", json.RawMessage(`{"paths":["/srv/app"]}`), "")
	if err != nil {
		t.Fatal(err)
	}
	task, err := e.Claim(a.ID)
	if err != nil || task == nil {
		t.Fatalf("claim: task=%+v err=%v", task, err)
	}
	var before int64
	if err := e.db.QueryRow("SELECT lease_until FROM tasks WHERE id=?", task.ID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(-30 * time.Second)
	if _, err := e.Heartbeat(a.ID, task.ID); err != nil {
		t.Fatalf("heartbeat after clock rollback: %v", err)
	}
	var after int64
	if err := e.db.QueryRow("SELECT lease_until FROM tasks WHERE id=?", task.ID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("lease moved from %d to %d after clock rollback; want it unchanged", before, after)
	}
}

func TestLateResultAfterReclaimRejected(t *testing.T) {
	e, _, c := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	first := enrollOne(t, e, p, nil)
	second := enrollOne(t, e, p, nil)
	_, _, err := e.CreateRun(p, "check", json.RawMessage(`{"paths":["/srv/app"]}`), "")
	if err != nil {
		t.Fatal(err)
	}
	task, err := e.Claim(first.ID)
	if err != nil || task == nil {
		t.Fatalf("first claim: task=%+v err=%v", task, err)
	}
	c.t = c.t.Add(61 * time.Second)
	if err := e.Reap(); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(11 * time.Second)
	reclaimed, err := e.Claim(second.ID)
	if err != nil || reclaimed == nil || reclaimed.ID != task.ID {
		t.Fatalf("reclaim: task=%+v err=%v", reclaimed, err)
	}
	if err := e.Complete(first.ID, task.ID, Outcome{ExitCode: 0}); statusOf(err) != 409 {
		t.Fatalf("late result error = %v, want 409", err)
	}
	if err := e.Complete(second.ID, task.ID, Outcome{ExitCode: 0}); err != nil {
		t.Fatalf("current holder result: %v", err)
	}
}

func TestCancelLeasedRunWaitsForAgent(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	a := enrollOne(t, e, p, nil)
	run, _, err := e.CreateRun(p, "check", json.RawMessage(`{"paths":["/srv/app"]}`), "")
	if err != nil {
		t.Fatal(err)
	}
	task, err := e.Claim(a.ID)
	if err != nil || task == nil {
		t.Fatalf("claim: task=%+v err=%v", task, err)
	}
	if err := e.Cancel(p, run.ID); err != nil {
		t.Fatal(err)
	}
	cancel, err := e.Heartbeat(a.ID, task.ID)
	if err != nil || !cancel {
		t.Fatalf("heartbeat cancel=%v err=%v, want true and nil", cancel, err)
	}
	if err := e.Complete(a.ID, task.ID, Outcome{ExitCode: 0}); err != nil {
		t.Fatalf("cancelled task result should be acknowledged and ignored: %v", err)
	}
	got, err := e.GetRun(p, run.ID)
	if err != nil || got.State != "cancelled" {
		t.Fatalf("run after cancelled result: %+v err=%v", got, err)
	}
}

func TestReaperKeepsCancelledRunFinal(t *testing.T) {
	e, _, c := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	a := enrollOne(t, e, p, nil)
	run, _, err := e.CreateRun(p, "check", json.RawMessage(`{"paths":["/srv/app"]}`), "")
	if err != nil {
		t.Fatal(err)
	}
	task, err := e.Claim(a.ID)
	if err != nil || task == nil {
		t.Fatalf("claim: task=%+v err=%v", task, err)
	}
	if err := e.Cancel(p, run.ID); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(61 * time.Second)
	if err := e.Reap(); err != nil {
		t.Fatal(err)
	}
	got, err := e.GetRun(p, run.ID)
	if err != nil || got.State != "cancelled" {
		t.Fatalf("reaper changed cancelled run: %+v err=%v", got, err)
	}
}

func TestApprovalRoleAndDuplicateDecision(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	admin := mustAuth(t, e, key)
	viewerKey, err := e.CreateKey(admin, RoleViewer, "read-only")
	if err != nil {
		t.Fatal(err)
	}
	viewer := mustAuth(t, e, viewerKey)
	a := enrollOne(t, e, admin, nil)
	_, _, err = e.CreateRun(admin, "heal", json.RawMessage(`{"paths":["/srv/app"]}`), "")
	if err != nil {
		t.Fatal(err)
	}
	task, err := e.Claim(a.ID)
	if err != nil || task == nil {
		t.Fatalf("claim: task=%+v err=%v", task, err)
	}
	if err := e.Complete(a.ID, task.ID, Outcome{ExitCode: 0, Output: json.RawMessage(`{"mirror_passed":true}`)}); err != nil {
		t.Fatal(err)
	}
	approvals, err := e.ListApprovals(admin, "pending")
	if err != nil || len(approvals) != 1 {
		t.Fatalf("approvals: %+v err=%v", approvals, err)
	}
	if err := e.Decide(viewer, approvals[0].ID, true, "not allowed"); statusOf(err) != 403 {
		t.Fatalf("viewer decision error = %v, want 403", err)
	}
	if err := e.Decide(admin, approvals[0].ID, true, "approved"); err != nil {
		t.Fatal(err)
	}
	if err := e.Decide(admin, approvals[0].ID, false, "second decision"); statusOf(err) != 409 {
		t.Fatalf("duplicate decision error = %v, want 409", err)
	}
}

func TestRunResumesAfterStoreReopen(t *testing.T) {
	e, path, c := tempEngine(t)
	_, key, err := e.CreateTenant("acme")
	if err != nil {
		t.Fatal(err)
	}
	p := mustAuth(t, e, key)
	a := enrollOne(t, e, p, nil)
	run, _, err := e.CreateRun(p, "check", json.RawMessage(`{"paths":["/srv/app"]}`), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	e2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer e2.Close()
	e2.Now = c.now
	p2 := mustAuth(t, e2, key)
	task, err := e2.Claim(a.ID)
	if err != nil || task == nil {
		t.Fatalf("claim after reopen: task=%+v err=%v", task, err)
	}
	if err := e2.Complete(a.ID, task.ID, Outcome{ExitCode: 0}); err != nil {
		t.Fatal(err)
	}
	got, err := e2.GetRun(p2, run.ID)
	if err != nil || got.State != "succeeded" {
		t.Fatalf("run after reopen: %+v err=%v", got, err)
	}
}

func TestReaperRecoversLeaseAfterStoreReopen(t *testing.T) {
	e, path, c := tempEngine(t)
	_, key, err := e.CreateTenant("acme")
	if err != nil {
		t.Fatal(err)
	}
	p := mustAuth(t, e, key)
	a := enrollOne(t, e, p, nil)
	run, _, err := e.CreateRun(p, "check", json.RawMessage(`{"paths":["/srv/app"]}`), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Claim(a.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	e2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer e2.Close()
	e2.Now = c.now
	c.t = c.t.Add(61 * time.Second)
	if err := e2.Reap(); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(11 * time.Second)
	task, err := e2.Claim(a.ID)
	if err != nil || task == nil || task.Attempt != 2 {
		t.Fatalf("claim recovered task: task=%+v err=%v", task, err)
	}
	got, err := e2.GetRun(mustAuth(t, e2, key), run.ID)
	if err != nil || got.State != "running" {
		t.Fatalf("run after recovery: %+v err=%v", got, err)
	}
}

func TestRevokingAgentRequeuesItsLease(t *testing.T) {
	e, _, c := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	admin := mustAuth(t, e, key)
	first := enrollOne(t, e, admin, nil)
	second := enrollOne(t, e, admin, nil)
	_, _, err := e.CreateRun(admin, "check", json.RawMessage(`{"paths":["/srv/app"]}`), "")
	if err != nil {
		t.Fatal(err)
	}
	task, err := e.Claim(first.ID)
	if err != nil || task == nil {
		t.Fatalf("first claim: task=%+v err=%v", task, err)
	}
	if err := e.RevokeAgent(admin, first.ID); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(11 * time.Second)
	reclaimed, err := e.Claim(second.ID)
	if err != nil || reclaimed == nil || reclaimed.ID != task.ID || reclaimed.Attempt != 2 {
		t.Fatalf("reclaimed after revocation: task=%+v err=%v", reclaimed, err)
	}
	if err := e.Complete(first.ID, task.ID, Outcome{ExitCode: 0}); statusOf(err) != 409 {
		t.Fatalf("revoked agent completion error = %v, want 409", err)
	}
}

func TestOversizedStderrRefused(t *testing.T) {
	e, _, _ := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	p := mustAuth(t, e, key)
	a := enrollOne(t, e, p, nil)
	_, _, err := e.CreateRun(p, "check", json.RawMessage(`{"paths":["/srv/app"]}`), "")
	if err != nil {
		t.Fatal(err)
	}
	task, err := e.Claim(a.ID)
	if err != nil || task == nil {
		t.Fatalf("claim: task=%+v err=%v", task, err)
	}
	err = e.Complete(a.ID, task.ID, Outcome{StderrTail: strings.Repeat("x", (64<<10)+1)})
	if statusOf(err) != 413 {
		t.Fatalf("large stderr: err=%v, want 413", err)
	}
}
