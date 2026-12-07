package rules

import (
	"io"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/go/internal/k8s"
)

func load(t *testing.T, path string) []k8s.Doc {
	t.Helper()
	docs := k8s.Load([]string{path}, io.Discard)
	if len(docs) == 0 {
		t.Fatalf("no objects in %s", path)
	}
	return docs
}

func ids(fs []Finding, res string) map[string]bool {
	out := map[string]bool{}
	for _, f := range fs {
		if f.Resource == res {
			out[f.RuleID] = true
		}
	}
	return out
}

func TestYAML11BoolsCannotHidePrivileged(t *testing.T) {
	got := ids(Scan(load(t, "../../testdata/edge.yaml"), nil), "Deployment/shop/sneaky")
	for _, id := range []string{"SN001", "SN003", "SN005", "SN006", "SN010"} {
		if !got[id] {
			t.Errorf("%s missing: `privileged: yes` / `hostPID: on` must count as true", id)
		}
	}
	if !got["SN002"] {
		t.Error(`allowPrivilegeEscalation: "no" is a quoted string, so escalation is still allowed`)
	}
}

func TestMergeKeysAndExplicitKeyWins(t *testing.T) {
	got := ids(Scan(load(t, "../../testdata/edge.yaml"), nil), "Pod/default/merged")
	if !got["SN001"] {
		t.Error("privileged: true from a << merge must be seen")
	}
	if !got["SN003"] {
		t.Error("explicit runAsNonRoot: false must beat the merged true")
	}
}

func TestListKindsAreFlattened(t *testing.T) {
	fs := Scan(load(t, "../../testdata/edge.yaml"), nil)
	if !ids(fs, "ClusterRole/_cluster/star")["SN012"] || !ids(fs, "Service/shop/np")["SN014"] {
		t.Error("objects inside a List must be scanned")
	}
}

func TestFixMakesRulesStopFiring(t *testing.T) {
	docs := load(t, "../../../engine/examples/vulnerable")
	for _, r := range All {
		if r.Fix == nil {
			continue
		}
		for _, d := range docs {
			if len(r.Check(d, docs)) > 0 {
				r.Fix(d)
				if left := r.Check(d, docs); len(left) > 0 {
					t.Errorf("%s fix left %v on %s", r.ID, left, d.Ref())
				}
			}
		}
	}
}

func TestImageTag(t *testing.T) {
	cases := map[string]string{"nginx": "", "nginx:latest": "latest", "reg.io:5000/app": "", "reg.io:5000/app:1.2": "1.2",
		"x@sha256:abc": "digest"}
	for in, want := range cases {
		if got := ImageTag(in); got != want {
			t.Errorf("ImageTag(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDuplicateKeysLastWinsLikeKubectl(t *testing.T) {
	docs := k8s.Load([]string{"../../testdata/dup.yaml"}, io.Discard)
	if len(docs) != 1 || k8s.Str(k8s.Get(docs[0], "spec", "type")) != "NodePort" {
		t.Fatalf("duplicate key must keep the last value, got %v", docs)
	}
}

func TestHardenedIsClean(t *testing.T) {
	if fs := Scan(load(t, "../../../engine/examples/hardened"), nil); len(fs) != 0 {
		var b strings.Builder
		for _, f := range fs {
			b.WriteString(f.RuleID + " " + f.Resource + "; ")
		}
		t.Fatalf("hardened example should be clean: %s", b.String())
	}
}

func TestUTF16AndBrokenBits(t *testing.T) {
	fs := Scan(load(t, "../../testdata/utf16.yaml"), nil)
	if !ids(fs, "Pod/shop/wide")["SN001"] {
		t.Error("UTF-16 manifest must be scanned")
	}
	fs = Scan(load(t, "../../testdata/broken_bits.yaml"), nil)
	if !ids(fs, "Pod/shop/weird")["SN001"] || !ids(fs, "RoleBinding/shop/nullref")["SN021"] {
		t.Error("a templated container entry or a null roleRef must not hide other holes")
	}
}
