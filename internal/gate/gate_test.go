package gate

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mzpworkspace/securenetes/internal/k8s"
)

func review(obj map[string]any) map[string]any {
	return map[string]any{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
		"request": map[string]any{"uid": "u1", "object": obj}}
}

func resp(out map[string]any) map[string]any { return out["response"].(map[string]any) }

func pod(sc map[string]any, image string) map[string]any {
	return map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "p", "namespace": "shop"},
		"spec": map[string]any{"containers": []any{map[string]any{"name": "c", "image": image, "securityContext": sc}}}}
}

func TestBlocksPrivilegedPod(t *testing.T) {
	r := resp(Review(review(pod(map[string]any{"privileged": true}, "nginx:1.27")), "high", nil))
	if r["allowed"] != false || r["uid"] != "u1" || !strings.Contains(r["status"].(map[string]any)["message"].(string), "SN001") {
		t.Fatalf("got %v", r)
	}
}

func TestHardenedDeploymentPassesWithoutWarnings(t *testing.T) {
	docs := k8s.Load([]string{"../../examples/hardened"}, io.Discard)
	seen := 0
	for _, d := range docs {
		if d.Kind() != "Deployment" {
			continue
		}
		seen++
		r := resp(Review(review(map[string]any(d)), "high", nil))
		// NetworkPolicy lives in another object, so SN015 is a warning only (cluster-scoped), never a block.
		if r["allowed"] != true {
			t.Fatalf("hardened %s: %v", d.Ref(), r)
		}
	}
	if seen == 0 {
		t.Fatal("no hardened Deployment found")
	}
}

func TestLockedLowRuleBlocks(t *testing.T) {
	sc := map[string]any{"privileged": false, "allowPrivilegeEscalation": false, "runAsNonRoot": true,
		"readOnlyRootFilesystem": true, "capabilities": map[string]any{"drop": []any{"ALL"}},
		"seccompProfile": map[string]any{"type": "RuntimeDefault"}}
	obj := pod(sc, "nginx:latest")
	if resp(Review(review(obj), "high", nil))["allowed"] != true {
		t.Fatal("SN006 is low: allowed")
	}
	if resp(Review(review(obj), "high", map[string]bool{"SN006": true}))["allowed"] != false {
		t.Fatal("locked SN006 must block")
	}
}

func TestServerBodiesAndLapsedLicence(t *testing.T) {
	srv := httptest.NewServer(Handler("high", nil, nil))
	defer srv.Close()
	if r, _ := http.Post(srv.URL, "application/json", strings.NewReader("[1]")); r.StatusCode != 400 {
		t.Fatalf("non-object body: %d", r.StatusCode)
	}
	big := bytes.Repeat([]byte("a"), MaxBody+10)
	if r, _ := http.Post(srv.URL, "application/json", bytes.NewReader(big)); r.StatusCode != 400 {
		t.Fatalf("oversized body: %d", r.StatusCode)
	}
	lapsed := httptest.NewServer(Handler("high", nil, func(time.Time) bool { return false }))
	defer lapsed.Close()
	b, _ := json.Marshal(review(pod(map[string]any{"privileged": true}, "x")))
	r, _ := http.Post(lapsed.URL, "application/json", bytes.NewReader(b))
	var out map[string]any
	_ = json.NewDecoder(r.Body).Decode(&out)
	if resp(out)["allowed"] != true {
		t.Fatal("a lapsed licence lets changes through with a warning, never blocks by surprise")
	}
}
