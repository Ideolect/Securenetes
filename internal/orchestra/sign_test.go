package orchestra

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLoadOrCreateServerKeyAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.key")
	key, err := LoadOrCreateServerKey(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("server key mode = %v err=%v, want 0600", info.Mode().Perm(), err)
	}
	again, err := LoadOrCreateServerKey(path)
	if err != nil || !key.PublicKey().Equal(again.PublicKey()) {
		t.Fatalf("reopen server key: equal=%v err=%v", key.PublicKey().Equal(again.PublicKey()), err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateServerKey(path); statusOf(err) != 403 {
		t.Fatalf("0644 key: err=%v, want 403", err)
	}
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateServerKey(path); statusOf(err) == 0 {
		t.Fatal("truncated key accepted")
	}
	const marker = "private-key-material-must-not-leak"
	if err := os.WriteFile(path, []byte(marker), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateServerKey(path); err == nil || strings.Contains(err.Error(), marker) {
		t.Fatalf("invalid key error leaked key bytes: %v", err)
	}
	if _, err := SignEnvelope([]byte(marker), Envelope{}); err == nil || strings.Contains(err.Error(), marker) {
		t.Fatalf("signing error leaked key bytes: %v", err)
	}
	if _, err := SignRequest([]byte(marker), "ag_1", "POST", "/v1/task", nil, time.Now(), strings.Repeat("a", 32)); err == nil ||
		strings.Contains(err.Error(), marker) {
		t.Fatalf("request-signing error leaked key bytes: %v", err)
	}
}

func TestLoadNextServerKeyRotation(t *testing.T) {
	dir := t.TempDir()
	current, err := LoadOrCreateServerKey(filepath.Join(dir, "current.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SN_ORCH_KEY_NEXT", "")
	if next, err := LoadNextServerKey(current); err != nil || next != nil {
		t.Fatalf("unset next key: next=%v err=%v", next, err)
	}
	nextPath := filepath.Join(dir, "next.key")
	next, err := LoadOrCreateServerKey(nextPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SN_ORCH_KEY_NEXT", nextPath)
	loadedNext, err := LoadNextServerKey(current)
	if err != nil || loadedNext == nil || !loadedNext.PublicKey().Equal(next.PublicKey()) {
		t.Fatalf("load next key: next=%v err=%v", loadedNext, err)
	}
	t.Setenv("SN_ORCH_KEY_NEXT", filepath.Join(dir, "current.key"))
	if _, err := LoadNextServerKey(current); err == nil {
		t.Fatal("current key was accepted as its own next key")
	}
}

func TestConcurrentServerKeyCreationUsesOneKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.key")
	const n = 16
	start := make(chan struct{})
	type result struct {
		key ServerKey
		err error
	}
	results := make(chan result, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			key, err := LoadOrCreateServerKey(path)
			results <- result{key: key, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	var expected ed25519.PublicKey
	for got := range results {
		if got.err != nil {
			t.Fatalf("concurrent key load: %v", got.err)
		}
		if expected == nil {
			expected = got.key.PublicKey()
			continue
		}
		if !expected.Equal(got.key.PublicKey()) {
			t.Fatal("concurrent key creation returned different server keys")
		}
	}
}

func TestEnvelopeVectorAndCanonicalSigning(t *testing.T) {
	raw, err := os.ReadFile("testdata/envelope-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	canonical, err := canonicalJSON(env)
	if err != nil {
		t.Fatal(err)
	}
	if string(canonical) != string(bytes.TrimSpace(raw)) {
		t.Fatalf("canonical vector drift:\ngot  %s\nwant %s", canonical, raw)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignEnvelopeAt(priv, env, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyEnvelope(priv.Public().(ed25519.PublicKey), signed, env.AgentID, time.Unix(1700000000, 0), nil); err != nil {
		t.Fatal(err)
	}
}

func TestSignedEnvelopeExpiresAfterFiveMinutes(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	env := Envelope{TaskID: "task_1", RunID: "run_1", AgentID: "ag_1",
		Argv: []string{"on", "/srv/app"}, TimeoutS: 60, Nonce: "nonce"}
	signed, err := SignEnvelopeAt(priv, env, now)
	if err != nil {
		t.Fatal(err)
	}
	if signed.V != 1 || signed.NotAfter != now.Add(5*time.Minute).Unix() {
		t.Fatalf("signed envelope version/expiry = %d/%d, want v1 and exactly five minutes", signed.V, signed.NotAfter)
	}
	if err := VerifyEnvelope(pub, signed, "ag_1", now.Add(5*time.Minute-time.Second), nil); err != nil {
		t.Fatalf("envelope expired early: %v", err)
	}
	if err := VerifyEnvelope(pub, signed, "ag_1", now.Add(5*time.Minute), nil); err == nil {
		t.Fatal("envelope accepted at its expiry time")
	}
}

func TestEnvelopeTamperingAndReplayRefused(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	env := Envelope{V: 1, TaskID: "task_1", RunID: "run_1", AgentID: "ag_1", Argv: []string{"on", "/srv/app", "--json"}, TimeoutS: 900, NotAfter: 2000, Nonce: "n"}
	signed, err := SignEnvelope(priv, env)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	if err := VerifyEnvelope(pub, signed, "ag_1", time.Unix(1000, 0), func(id string) bool { return seen[id] }); err != nil {
		t.Fatal(err)
	}
	seen["task_1"] = true
	if err := VerifyEnvelope(pub, signed, "ag_1", time.Unix(1000, 0), func(id string) bool { return seen[id] }); statusOf(err) != 401 {
		t.Fatalf("replay: err=%v", err)
	}

	cases := []func(*SignedEnvelope){
		func(s *SignedEnvelope) {
			sig, err := base64.RawURLEncoding.DecodeString(s.Signature)
			if err != nil {
				t.Fatal(err)
			}
			sig[0] ^= 1
			s.Signature = base64.RawURLEncoding.EncodeToString(sig)
		},
		func(s *SignedEnvelope) { s.Argv[1] = "/srv/apq" },
		func(s *SignedEnvelope) { s.NotAfter++ },
		func(s *SignedEnvelope) { s.AgentID = "ah_1" },
		func(s *SignedEnvelope) { s.TaskID = "task_2" },
	}
	for i, mutate := range cases {
		c := signed
		c.Argv = append([]string(nil), signed.Argv...)
		mutate(&c)
		selfID := "ag_1"
		if i == 3 {
			selfID = c.AgentID
		}
		if err := VerifyEnvelope(pub, c, selfID, time.Unix(1000, 0), nil); err == nil {
			t.Errorf("tampered envelope case %d accepted", i)
		}
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := VerifyEnvelope(otherPub, signed, "ag_1", time.Unix(1000, 0), nil); err == nil {
		t.Fatal("envelope signed by another key accepted")
	}
	expired := signed
	expired.NotAfter = 1000
	if err := VerifyEnvelope(pub, expired, "ag_1", time.Unix(1000, 0), nil); err == nil {
		t.Fatal("expired envelope accepted")
	}
}

func TestSigningRejectsMalformedKeys(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	badPriv := append(ed25519.PrivateKey(nil), priv...)
	badPriv[len(badPriv)-1] ^= 1
	env := Envelope{V: 1, TaskID: "task_1", RunID: "run_1", AgentID: "ag_1",
		Argv: []string{"on", "/srv/app"}, TimeoutS: 60, NotAfter: 2000, Nonce: "nonce"}
	if _, err := SignEnvelope(badPriv, env); err == nil {
		t.Fatal("malformed private key signed an envelope")
	}
	if _, err := SignRequest(badPriv, "ag_1", "POST", "/v1/task", nil, time.Unix(1000, 0), strings.Repeat("a", 32)); err == nil {
		t.Fatal("malformed private key signed a request")
	}
	if _, err := SignKeyAnnouncement(badPriv, pub, time.Unix(2000, 0)); err == nil {
		t.Fatal("malformed private key signed a key announcement")
	}
	if (ServerKey{Private: badPriv}).PublicKey() != nil {
		t.Fatal("malformed private key produced a public key")
	}
	signed, err := SignEnvelope(priv, env)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyEnvelope(nil, signed, "ag_1", time.Unix(1000, 0), nil); err == nil {
		t.Fatal("nil public key verified an envelope")
	}
	if err := VerifyKeyAnnouncement(nil, KeyAnnouncement{}); err == nil {
		t.Fatal("nil pinned key verified an announcement")
	}
}

func TestRequestSigningAndNonceReplay(t *testing.T) {
	e, _, c := tempEngine(t)
	_, key, _ := e.CreateTenant("acme")
	admin := mustAuth(t, e, key)
	agent := enrollOne(t, e, admin, nil)
	agentPub, agentPriv, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := e.db.Exec("UPDATE agents SET public_key=? WHERE id=?", agentPub, agent.ID); err != nil {
		t.Fatal(err)
	}
	nonce := strings.Repeat("ab", 16)
	h, err := SignRequest(agentPriv, agent.ID, "POST", "/v1/task", []byte(`{"x":1}`), c.t, nonce)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse("/v1/task")
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Method: "POST", URL: u, Header: h}
	r.Header = h
	if _, err := VerifyRequest(e, r, []byte(`{"x":1}`)); err != nil {
		t.Fatalf("valid request refused: %v", err)
	}
	if _, err := VerifyRequest(e, r, []byte(`{"x":2}`)); statusOf(err) != 401 {
		t.Fatalf("changed body: err=%v", err)
	}
	r.URL, _ = url.Parse("/v1/changed")
	if _, err := VerifyRequest(e, r, []byte(`{"x":1}`)); statusOf(err) != 401 {
		t.Fatalf("changed path: err=%v", err)
	}
	r.URL, _ = url.Parse("/v1/task")
	r.Method = "GET"
	if _, err := VerifyRequest(e, r, []byte(`{"x":1}`)); statusOf(err) != 401 {
		t.Fatalf("changed method: err=%v", err)
	}
	r.Method = "POST"

	nonce2 := strings.Repeat("cd", 16)
	h, err = SignRequest(agentPriv, agent.ID, "POST", "/v1/task", nil, c.t, nonce2)
	if err != nil {
		t.Fatal(err)
	}
	r.Header = h
	if _, err := VerifyRequest(e, r, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRequest(e, r, nil); statusOf(err) != 401 {
		t.Fatalf("nonce replay: err=%v", err)
	}

	if _, err := SignRequest(agentPriv, agent.ID, "POST", "/v1/task", nil, c.t, "bad"); statusOf(err) != 400 {
		t.Fatalf("malformed nonce signer error = %v, want 400", err)
	}
	r.Header = make(http.Header)
	r.Header.Set(RequestAgentHeader, agent.ID)
	r.Header.Set(RequestTimeHeader, fmt.Sprint(c.t.Unix()))
	r.Header.Set(RequestNonceHeader, "bad")
	if _, err := VerifyRequest(e, r, nil); statusOf(err) != 401 {
		t.Fatalf("bad/missing nonce request: err=%v", err)
	}

	h, err = SignRequest(agentPriv, agent.ID, "POST", "/v1/task", nil, c.t.Add(-301*time.Second), strings.Repeat("ef", 16))
	if err != nil {
		t.Fatal(err)
	}
	r.Header = h
	if _, err := VerifyRequest(e, r, nil); statusOf(err) != 401 {
		t.Fatalf("time skewed request: err=%v", err)
	}
	h, err = SignRequest(agentPriv, agent.ID, "POST", "/v1/task", nil, c.t.Add(301*time.Second), strings.Repeat("12", 16))
	if err != nil {
		t.Fatal(err)
	}
	r.Header = h
	if _, err := VerifyRequest(e, r, nil); statusOf(err) != 401 {
		t.Fatalf("future time-skewed request: err=%v", err)
	}
	r.Header.Del(RequestSigHeader)
	if _, err := VerifyRequest(e, r, nil); statusOf(err) != 401 {
		t.Fatalf("missing signature header: err=%v", err)
	}
	h, err = SignRequest(agentPriv, agent.ID, "POST", "/v1/task", nil, c.t, strings.Repeat("34", 16))
	if err != nil {
		t.Fatal(err)
	}
	r.Header = h
	if err := e.RevokeAgent(admin, agent.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRequest(e, r, nil); statusOf(err) != 401 {
		t.Fatalf("revoked agent request: err=%v", err)
	}
}

func TestCheckServerKeyAndRotation(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	nextPub, nextPriv, _ := ed25519.GenerateKey(rand.Reader)
	fp := Fingerprint(pub)
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	if err := CheckServerKey(fp, pubB64); err != nil {
		t.Fatal(err)
	}
	if err := CheckServerKey(strings.Repeat("0", 64), pubB64); err == nil {
		t.Fatal("wrong pin accepted")
	}
	announcement, err := SignKeyAnnouncement(priv, nextPub, time.Unix(2000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyKeyAnnouncement(pub, announcement); err != nil {
		t.Fatal(err)
	}
	rotatedPub, err := base64.StdEncoding.DecodeString(announcement.NextPublicKey)
	if err != nil || !ed25519.PublicKey(rotatedPub).Equal(nextPub) {
		t.Fatalf("announcement did not pin the announced key: err=%v", err)
	}
	tamperedAnnouncement := announcement
	tamperedAnnouncement.NotBefore++
	if err := VerifyKeyAnnouncement(pub, tamperedAnnouncement); err == nil {
		t.Fatal("tampered key announcement accepted")
	}
	if err := VerifyKeyAnnouncement(nextPub, announcement); err == nil {
		t.Fatal("announcement signed by an unpinned key accepted")
	}
	rotatedEnv := Envelope{V: 1, TaskID: "task_next", RunID: "run_next", AgentID: "ag_1",
		Argv: []string{"verify", "/srv/app", "--json"}, TimeoutS: 900, NotAfter: 3000, Nonce: "next"}
	signed, _ := SignEnvelope(nextPriv, rotatedEnv)
	if err := VerifyEnvelope(nextPub, signed, "ag_1", time.Unix(2100, 0), nil); err != nil {
		t.Fatal(err)
	}
	if err := VerifyEnvelope(pub, signed, "ag_1", time.Unix(2100, 0), nil); err == nil {
		t.Fatal("new-key envelope accepted by the retired current key")
	}
	_, neverPinnedPriv, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := SignEnvelope(neverPinnedPriv, rotatedEnv)
	if err := VerifyEnvelope(pub, other, "ag_1", time.Unix(2100, 0), nil); err == nil {
		t.Fatal("never-pinned key envelope accepted")
	}
}
