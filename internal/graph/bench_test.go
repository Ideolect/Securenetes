package graph

import (
	"fmt"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

var benchSinkGraph *Graph
var benchSinkChoke Result

// generatedBenchDocs is a deterministic generated cluster of ~10,000 objects: 8,000 Deployments (1,000 distinct
// app labels over 100 namespaces, every tenth reading a Secret, every hundredth privileged), 1,500 Services
// (a third LoadBalancer), and 500 ConfigMaps.
func generatedBenchDocs() []k8s.Doc {
	docs := make([]k8s.Doc, 0, 10000)
	for i := 0; i < 8000; i++ {
		label := fmt.Sprintf("app-%04d", i%1000)
		container := map[string]any{"name": "web", "image": "nginx:1.27"}
		if i%100 == 0 {
			container["securityContext"] = map[string]any{"privileged": true}
		}
		if i%10 == 0 {
			container["env"] = []any{
				map[string]any{"name": "TOKEN", "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "payment-api", "key": "token"}}},
			}
		}
		docs = append(docs, k8s.Doc{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]any{
				"name":      fmt.Sprintf("app-%05d", i),
				"namespace": fmt.Sprintf("ns-%03d", i%100),
				"labels":    map[string]any{"app": label},
			},
			"spec": map[string]any{
				"template": map[string]any{
					"metadata": map[string]any{"labels": map[string]any{"app": label}},
					"spec":     map[string]any{"containers": []any{container}},
				},
			},
		})
	}
	for j := 0; j < 1500; j++ {
		typ := "ClusterIP"
		if j%3 == 0 {
			typ = "LoadBalancer"
		}
		docs = append(docs, k8s.Doc{
			"apiVersion": "v1",
			"kind":       "Service",
			"metadata": map[string]any{
				"name":      fmt.Sprintf("svc-%04d", j),
				"namespace": fmt.Sprintf("ns-%03d", j%100),
			},
			"spec": map[string]any{
				"type":     typ,
				"selector": map[string]any{"app": fmt.Sprintf("app-%04d", j%1000)},
			},
		})
	}
	for k := 0; k < 500; k++ {
		docs = append(docs, k8s.Doc{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata": map[string]any{
				"name":      fmt.Sprintf("cfg-%03d", k),
				"namespace": fmt.Sprintf("ns-%03d", k%100),
			},
			"data": map[string]any{"k": "v"},
		})
	}
	return docs
}

func BenchmarkGraphBuild10k(b *testing.B) {
	docs := generatedBenchDocs()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSinkGraph = Build(docs)
	}
}

func BenchmarkChokePoints10k(b *testing.B) {
	docs := generatedBenchDocs()
	g := Build(docs)
	findings := rules.Scan(docs, nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSinkChoke = ChokePoints(g, findings)
	}
}
