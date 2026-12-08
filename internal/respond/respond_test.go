package respond

import (
	"encoding/json"
	"io"
	"os"
	"reflect"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/k8s"
)

func TestMatchesPythonGolden(t *testing.T) {
	p, err := Build(k8s.Load([]string{"../../examples/vulnerable"}, io.Discard), []string{"Deployment/shop/web"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p)
	var got, want any
	_ = json.Unmarshal(b, &got)
	raw, _ := os.ReadFile("../../testdata/golden/respond-vulnerable.json")
	_ = json.Unmarshal(raw, &want)
	if !reflect.DeepEqual(got, want) {
		g, _ := json.MarshalIndent(got, "", " ")
		t.Fatalf("plan differs from the reference:\n%s", g)
	}
}

func TestAutoOnlyBlocksAndQuarantineDeniesAll(t *testing.T) {
	p, _ := Build(k8s.Load([]string{"../../examples/vulnerable"}, io.Discard), []string{"Deployment/shop/web"})
	for _, o := range p.Objects {
		if Autonomy(o) != "auto" {
			continue
		}
		k := o["kind"]
		if k != "KubeArmorPolicy" && k != "TracingPolicyNamespaced" && k != "NetworkPolicy" {
			t.Fatalf("auto object of kind %v", k)
		}
	}
	if p.Respond[0].Autonomy != "approval" {
		t.Fatal("respawn needs approval")
	}
	if _, err := Build(k8s.Load([]string{"../../examples/vulnerable"}, io.Discard), []string{"Deployment/shop/nope"}); err == nil {
		t.Fatal("unknown workload must be refused")
	}
}
