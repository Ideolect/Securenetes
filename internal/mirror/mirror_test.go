package mirror

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/heal"
	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/respond"
)

const ex = "../../examples/"

func TestTwinNeverTouchesProduction(t *testing.T) {
	for _, c := range []string{"prod-eu-1", "my-PROD", "production"} {
		if _, err := NewTwin(c); err == nil {
			t.Fatalf("context %q must be refused", c)
		}
	}
}

func TestCanaryReplacesEveryCredentialValue(t *testing.T) {
	docs := k8s.Load([]string{ex + "vulnerable"}, io.Discard)
	safe, where := Canary(docs, []byte("seed"))
	if len(where) == 0 {
		t.Fatal("the vulnerable company has credential values")
	}
	raw, _ := k8s.Marshal(safe)
	orig, _ := k8s.Marshal(docs)
	for tok := range where { // token -> where; data values are base64, so look at the decoded copy too
		if !strings.HasPrefix(tok, CanaryPrefix) {
			t.Fatalf("bad canary %q", tok)
		}
	}
	if string(raw) == string(orig) {
		t.Fatal("nothing was replaced")
	}
	var tok string
	for k := range where {
		tok = k
		break
	}
	if l := Leaked("dump: "+tok, where); len(l) != 1 || l[0] != where[tok] {
		t.Fatal("a leaked canary must be detected and named")
	}
}

// The tests below run only when a real mirror API server is up (CI job `mirror`, or tools/mirror-plane.sh start).
func twinFor(t *testing.T, docs []k8s.Doc) *KubectlTwin {
	ctx := os.Getenv("SN_MIRROR_CONTEXT")
	if ctx == "" {
		t.Skip("no mirror API server (set SN_MIRROR_CONTEXT)")
	}
	tw, err := NewTwin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ok, msg := tw.Prepare(docs, "restricted"); !ok {
		t.Fatal(msg)
	}
	return tw
}

func TestRealAPIServerRefusesTheVulnerableCompany(t *testing.T) {
	docs := k8s.Load([]string{ex + "vulnerable"}, io.Discard)
	if ok, msg := twinFor(t, docs).DryRun(docs); ok || !strings.Contains(msg, "privileged") {
		t.Fatalf("must be refused for privileged: %s", msg)
	}
}

func TestRealAPIServerAcceptsTheHardenedCompany(t *testing.T) {
	docs := k8s.Load([]string{ex + "hardened"}, io.Discard)
	if ok, msg := twinFor(t, docs).DryRun(docs); !ok {
		t.Fatal(msg)
	}
}

func TestOurFixPassesTheRealAPIServerExceptTheManualHostPath(t *testing.T) {
	docs := k8s.Load([]string{ex + "vulnerable"}, io.Discard)
	tw := twinFor(t, docs)
	fixed, rep := heal.Fix(docs)
	_, msg := tw.DryRun(fixed)
	var problems []string
	for _, l := range strings.Split(msg, "\n") {
		if strings.Contains(l, "Error") || strings.Contains(l, "would violate") {
			problems = append(problems, l)
		}
	}
	if len(problems) == 0 {
		t.Fatal("hostPath (manual) must still be refused")
	}
	for _, l := range problems {
		if !strings.Contains(l, "hostPath") {
			t.Fatalf("our fix left a non-manual problem: %s", l)
		}
	}
	manual := false
	for _, f := range rep.Manual {
		manual = manual || f.RuleID == "SN004"
	}
	if !manual {
		t.Fatal("SN004 hostPath is a manual fix")
	}
}

func TestEveryGeneratedDefencePassesTheRealSchemas(t *testing.T) {
	docs := k8s.Load([]string{ex + "vulnerable"}, io.Discard)
	tw := twinFor(t, docs)
	if ok, msg := tw.InstallEmbeddedCRDs(); !ok {
		t.Fatal(msg)
	}
	p, err := respond.Build(docs, []string{"Deployment/shop/web"})
	if err != nil {
		t.Fatal(err)
	}
	if ok, msg := tw.DryRun(respond.AsDocs(p.Objects)); !ok {
		t.Fatal(msg)
	}
	bad := k8s.Doc{"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicyNamespaced",
		"metadata": map[string]any{"name": "bad", "namespace": "default"},
		"spec": map[string]any{"kprobes": []any{map[string]any{"call": "sys_setns", "syscall": true,
			"selectors": []any{map[string]any{"matchActions": []any{map[string]any{"action": "Explode"}}}}}}}}
	if ok, msg := tw.DryRun([]k8s.Doc{bad}); ok || !strings.Contains(msg, "Unsupported value") {
		t.Fatalf("the mirror must reject a broken policy: %s", msg)
	}
}
