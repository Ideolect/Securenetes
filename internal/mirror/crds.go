package mirror

import (
	"embed"
	"sort"
	"strings"
)

// The real CRDs (Tetragon, KubeArmor) ship inside the binary, so the mirror schema-checks runtime defences
// wherever Securenetes runs, with no folder to find.
//
//go:embed crds/*.yaml
var crdFS embed.FS

// InstallEmbeddedCRDs installs the bundled CRDs into the twin.
func (t *KubectlTwin) InstallEmbeddedCRDs() (bool, string) {
	entries, _ := crdFS.ReadDir("crds")
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	var parts []string
	for _, n := range names {
		b, err := crdFS.ReadFile("crds/" + n)
		if err == nil {
			parts = append(parts, string(b))
		}
	}
	body := []byte(strings.Join(parts, "\n---\n"))
	code, o, e := t.run([]string{"apply"}, body)
	if code != 0 {
		return false, tail(o+e, 2000)
	}
	// a fresh API server serves a new CRD's kind only once it is Established; policies applied before that
	// are refused with "no matches for kind"
	code, o2, e2 := t.run([]string{"wait", "--for=condition=established", "--timeout=60s"}, body)
	return code == 0, tail(o+e+o2+e2, 2000)
}
