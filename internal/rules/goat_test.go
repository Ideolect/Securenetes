package rules

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/k8s"
)

// Benchmark: how many Kubernetes Goat scenarios does Securenetes catch? The number may only go up.
//
//	git clone --depth 1 https://github.com/madhuakula/kubernetes-goat /tmp/kg
//	SN_GOAT=/tmp/kg go test ./internal/rules -run TestGoat -v
//
// hit = every expected rule fires on that scenario's files; partial = some; miss = none, or the hole needs a
// capability we don't have yet (needs). Tool-demo scenarios (CIS runners, Falco, Kyverno) are not holes.
type goatScenario struct {
	n      int
	title  string
	expect map[string][]string // file under the repo -> rules that prove we saw the real hole
	needs  string
}

var goat = []goatScenario{
	{1, "Sensitive keys in codebases", nil, "SN037 needs `scan --cve` (Trivy) on the image"},
	{2, "DIND exploitation", map[string][]string{"scenarios/health-check/deployment.yaml": {"SN001", "SN004"}}, ""},
	{3, "SSRF to cloud metadata", map[string][]string{"scenarios/internal-proxy/deployment.yaml": {"SN015"}},
		"Helm render (metadata-db chart) + SSRF probe in mirror"},
	{4, "Container escape to host", map[string][]string{"scenarios/system-monitor/deployment.yaml": {"SN001", "SN004", "SN005"}}, ""},
	{7, "Attacking private registry", map[string][]string{"scenarios/poor-registry/deployment.yaml": {"SN038"}}, ""},
	{8, "NodePort exposed services", map[string][]string{"scenarios/internal-proxy/deployment.yaml": {"SN014"}}, ""},
	{9, "Helm v2 tiller (deprecated)", map[string][]string{"infrastructure/helm-tiller/pwnchart/templates/clusterrole.yaml": {"SN012"}},
		"Helm render (binding is a template)"},
	{10, "Crypto miner container", map[string][]string{"scenarios/batch-check/job.yaml": {"SN007"}}, "image behaviour / runtime (Falco)"},
	{11, "Namespaces bypass", map[string][]string{"scenarios/cache-store/deployment.yaml": {"SN015", "SN040", "SN041"}}, ""},
	{12, "Gaining environment information", map[string][]string{"scenarios/system-monitor/deployment.yaml": {"SN011"}},
		"runtime view of env inside the pod"},
	{13, "DoS memory/CPU", map[string][]string{"scenarios/hunger-check/deployment.yaml": {"SN007"}}, ""},
	{15, "Hidden in layers", nil, "SN037 needs `scan --cve` (Trivy) on the image"},
	{16, "RBAC least privilege", map[string][]string{"scenarios/hunger-check/deployment.yaml": {"SN012"},
		"scenarios/insecure-rbac/setup.yaml": {"SN013"}}, ""},
}

// goatFloor is today's score; a change that lowers it fails.
const goatFloor, goatPartialFloor = 7, 3

func TestGoat(t *testing.T) {
	repo := os.Getenv("SN_GOAT")
	if repo == "" {
		t.Skip("set SN_GOAT to a kubernetes-goat clone")
	}
	root, _ := filepath.Abs(repo)
	fired := map[string]map[string]bool{}
	for _, f := range Scan(k8s.Load([]string{filepath.Join(repo, "scenarios"), filepath.Join(repo, "infrastructure")}, io.Discard), nil) {
		abs, _ := filepath.Abs(f.Source)
		rel, err := filepath.Rel(root, abs)
		if err != nil {
			continue
		}
		if fired[rel] == nil {
			fired[rel] = map[string]bool{}
		}
		fired[rel][f.RuleID] = true
	}
	hit, partial := 0, 0
	for _, s := range goat {
		want, got := 0, 0
		for path, rs := range s.expect {
			for _, r := range rs {
				want++
				if fired[path][r] {
					got++
				}
			}
		}
		status := "miss"
		switch {
		case want > 0 && got == want && s.needs == "":
			status = "hit"
			hit++
		case got > 0:
			status = "partial"
			partial++
		}
		t.Logf("  %-7s #%-2d %s %s", status, s.n, s.title, s.needs)
	}
	t.Logf("Kubernetes Goat: %d/%d caught fully, %d partly", hit, len(goat), partial)
	if hit < goatFloor || hit+partial < goatFloor+goatPartialFloor {
		t.Fatalf("score went down: %d hit, %d partial (floor %d / %d)", hit, partial, goatFloor, goatPartialFloor)
	}
}

// TestRealWorld scans real repos (SN_REALWORLD=dir:dir:...): no crash, every finding complete, same result twice.
func TestRealWorld(t *testing.T) {
	dirs := os.Getenv("SN_REALWORLD")
	if dirs == "" {
		t.Skip("set SN_REALWORLD to colon-separated repo clones")
	}
	for _, d := range filepath.SplitList(dirs) {
		docs := k8s.Load([]string{d}, io.Discard)
		a, b := Scan(docs, nil), Scan(k8s.Load([]string{d}, io.Discard), nil)
		if len(a) != len(b) {
			t.Fatalf("%s: not deterministic (%d vs %d)", d, len(a), len(b))
		}
		for i, f := range a {
			if f != b[i] {
				t.Fatalf("%s: not deterministic at %d", d, i)
			}
			if f.RuleID == "" || f.Severity == "" || f.Resource == "" || f.Solution == "" {
				t.Fatalf("%s: incomplete finding %+v", d, f)
			}
		}
		t.Logf("%s: %d objects, %d findings", d, len(docs), len(a))
	}
}
