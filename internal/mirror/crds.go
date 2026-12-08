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
	code, o, e := t.run([]string{"apply"}, []byte(strings.Join(parts, "\n---\n")))
	return code == 0, tail(o+e, 2000)
}
