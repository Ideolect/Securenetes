package prove

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/k8s"
)

func TestProofNeedsAllThreeGates(t *testing.T) {
	ok := (&Proof{AttackBefore: "WORKED", AttackAfter: "BLOCKED", HealthAfter: "PASS"}).seal()
	if !ok.Proven {
		t.Fatal("all three gates passed")
	}
	for _, p := range []*Proof{
		{AttackBefore: "BLOCKED", AttackAfter: "BLOCKED", HealthAfter: "PASS"}, // hole was never real
		{AttackBefore: "WORKED", AttackAfter: "WORKED", HealthAfter: "PASS"},   // heal did not stop it
		{AttackBefore: "WORKED", AttackAfter: "BLOCKED", HealthAfter: "FAIL"},  // heal broke the service
	} {
		if p.seal().Proven {
			t.Fatalf("must not be proven: %+v", p)
		}
	}
}

func TestCanaryPasswords(t *testing.T) {
	d := k8s.Doc{"kind": "Deployment", "metadata": map[string]any{"name": "d", "namespace": "n"},
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{
			map[string]any{"name": "c", "image": "postgres:16", "env": []any{
				map[string]any{"name": "POSTGRES_PASSWORD", "value": "real-one"}, map[string]any{"name": "TZ", "value": "UTC"}}}}}}}}
	env := envOf(d)
	if env["TZ"] != "UTC" || !strings.HasPrefix(env["POSTGRES_PASSWORD"], "canary-") {
		t.Fatalf("got %v", env)
	}
}

// Real attack -> heal -> re-attack in Docker. Runs when SN_DOCKER_MIRROR=1 (CI job `mirror`).
func TestRealMirror(t *testing.T) {
	if os.Getenv("SN_DOCKER_MIRROR") != "1" {
		t.Skip("set SN_DOCKER_MIRROR=1")
	}
	m, err := New("")
	if err != nil || !m.Available() {
		t.Fatal("docker not available")
	}
	if err := m.Open(); err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	proofs, err := Run(k8s.Load([]string{"../../examples/vulnerable"}, io.Discard), m, true)
	if err != nil {
		t.Fatal(err)
	}
	holes := map[string]bool{}
	for _, p := range proofs {
		holes[p.Hole] = true
		if !p.Proven {
			t.Errorf("not proven: %+v", p)
		}
	}
	for _, h := range []string{"SN040 Redis without a password", "SN040 PostgreSQL trust login", "T1190 sql-injection"} {
		if !holes[h] {
			t.Errorf("missing proof for %s", h)
		}
	}
	if _, out := m.run(0, "ps", "-a", "--filter", "name="+m.Net, "-q"); out != "" {
		t.Errorf("mirror left containers behind: %s", out)
	}
}
