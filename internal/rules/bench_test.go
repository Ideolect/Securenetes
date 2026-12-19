package rules

import (
	"fmt"
	"io"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/k8s"
)

var benchSink []Finding

func benchDocs(b *testing.B, path string) []k8s.Doc {
	b.Helper()
	docs := k8s.Load([]string{path}, io.Discard)
	if len(docs) == 0 {
		b.Fatalf("no objects in %s", path)
	}
	return docs
}

// generatedBenchDocs is a deterministic generated cluster: n Deployments over 100 namespaces, each with one
// latest-tagged container, so every rule that walks a pod spec has work and findings fire.
func generatedBenchDocs(n int) []k8s.Doc {
	docs := make([]k8s.Doc, 0, n)
	for i := 0; i < n; i++ {
		docs = append(docs, k8s.Doc{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]any{
				"name":      fmt.Sprintf("app-%05d", i),
				"namespace": fmt.Sprintf("ns-%03d", i%100),
				"labels":    map[string]any{"app": "web"},
			},
			"spec": map[string]any{
				"template": map[string]any{
					"metadata": map[string]any{"labels": map[string]any{"app": "web"}},
					"spec": map[string]any{
						"containers": []any{
							map[string]any{"name": "web", "image": "nginx:latest"},
						},
					},
				},
			},
		})
	}
	return docs
}

func BenchmarkRuleScanExamples(b *testing.B) {
	docs := benchDocs(b, "../../examples/vulnerable")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSink = Scan(docs, nil)
	}
}

func BenchmarkRuleScanGenerated10k(b *testing.B) {
	docs := generatedBenchDocs(10000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSink = Scan(docs, nil)
	}
}
