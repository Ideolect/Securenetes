// Package pack is Securenetes' plugin system: one plugin holds many packs. Switched on, it analyzes
// the folder, every pack says whether it fits, and only the packs that fit run.
package pack

import (
	"io"
	"io/fs"
	"path/filepath"
	"sort"

	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

// Status of a pack in this build.
const (
	Ready     = "ready"     // detects, scans and heals
	Collector = "collector" // detected; needs a collector to read the real system (its heal plan is ready)
)

// Opts are run options every pack gets.
type Opts struct {
	Online bool      // look advisories up online (OSV)
	Warn   io.Writer // warnings about unreadable files
}

// Heal is the result of healing a copy.
type Heal struct {
	Healed  []rules.Finding // holes the fix closed (re-scanned to prove it)
	Manual  []rules.Finding // holes a person must fix (solution given)
	After   []rules.Finding // what a re-scan of the healed copy still finds
	Written []string        // files of the healed copy
	// Apply writes the same heal to the real files (called only after the mirror passed).
	Apply func() ([]string, error)
}

// Pack is one plug in the plugin.
type Pack interface {
	Name() string
	Status() string
	// Match reports whether a file is evidence that this pack fits.
	Match(path string, head func() string) bool
	// Scan finds holes in the given roots.
	Scan(roots []string, o Opts) ([]rules.Finding, error)
	// Heal writes a healed copy into out and re-scans it.
	Heal(roots []string, out string, o Opts) (*Heal, error)
}

var registry []Pack

// Register adds a pack to the plugin.
func Register(p Pack) { registry = append(registry, p) }

// All packs, in registration order.
func All() []Pack { return registry }

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"__pycache__": true, ".terraform": true, "dist": true, "build": true, k8s.StateDir: true}

// Profile is what analysis found.
type Profile struct {
	Evidence map[string][]string // pack -> up to 5 files
	Size     string              // startup | business | infra
}

// Selected packs, in registration order.
func (p Profile) Selected() []Pack {
	var out []Pack
	for _, pk := range registry {
		if len(p.Evidence[pk.Name()]) > 0 {
			out = append(out, pk)
		}
	}
	return out
}

// Analyze walks the roots once and lets every pack claim the files that show it fits.
func Analyze(roots []string) Profile {
	ev := map[string][]string{}
	visit := func(path string) {
		var head *string
		read := func() string {
			if head == nil {
				h := readHead(path, 4096)
				head = &h
			}
			return *head
		}
		for _, pk := range registry {
			if len(ev[pk.Name()]) < 5 && pk.Match(path, read) {
				ev[pk.Name()] = append(ev[pk.Name()], path)
			}
		}
	}
	for _, r := range roots {
		_ = filepath.WalkDir(r, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if path != r && skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			visit(path)
			return nil
		})
	}
	if len(ev["kubernetes"]) > 0 { // databases are found inside the manifests, by image or port
		for _, d := range k8s.Load(roots, io.Discard) {
			if rules.DBEngine(d) != "" && len(ev["databases"]) < 5 {
				ev["databases"] = append(ev["databases"], d.Ref())
			}
		}
	}
	n := len(ev)
	size := "startup"
	if n >= 5 || len(ev["windows-ad"]) > 0 {
		size = "infra"
	} else if n >= 3 {
		size = "business"
	}
	for k := range ev {
		sort.Strings(ev[k])
	}
	return Profile{Evidence: ev, Size: size}
}
