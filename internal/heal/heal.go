// Package heal fixes Kubernetes holes on a copy (re-scanned to prove it), compares switches and keeps the
// regression lock: a rule locked after its fix must never fire again.
package heal

import (
	"encoding/json"
	"os"
	"sort"

	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

// LockFile is the default lock file name.
const LockFile = ".securenetes-lock.json"

// Report of a heal run.
type Report struct {
	Fixed  []rules.Finding
	Failed []rules.Finding
	Manual []rules.Finding
}

type rr struct{ rule, res string }

// Fix heals a copy of docs and re-scans it.
func Fix(docs []k8s.Doc) ([]k8s.Doc, Report) {
	before := rules.Scan(docs, nil)
	fixed := k8s.Clone(docs)
	for _, d := range fixed {
		for _, r := range rules.All {
			if r.Fix != nil && len(r.Check(d, fixed)) > 0 {
				r.Fix(d)
			}
		}
	}
	still := map[rr]bool{}
	for _, f := range rules.Scan(fixed, nil) {
		still[rr{f.RuleID, f.Resource}] = true
	}
	var rep Report
	for _, f := range before {
		switch {
		case !f.Fixable:
			rep.Manual = append(rep.Manual, f)
		case still[rr{f.RuleID, f.Resource}]:
			rep.Failed = append(rep.Failed, f)
		default:
			rep.Fixed = append(rep.Fixed, f)
		}
	}
	return fixed, rep
}

// WriteInPlace rewrites each source file with its fixed docs (rendered Helm output is never written back).
func WriteInPlace(docs []k8s.Doc, only map[string]bool) ([]string, error) {
	var keep []k8s.Doc
	for _, d := range docs {
		src := d.Source()
		if src == "" || len(src) > 16 && src[len(src)-16:] == "(helm template)" || (only != nil && !only[src]) {
			continue
		}
		keep = append(keep, d)
	}
	return k8s.WriteBySource(keep, "")
}

// SwitchReport compares two scans.
type SwitchReport struct {
	New, Resolved, Unchanged, Regressions []rules.Finding
}

type fk struct{ rule, res, detail string }

// Compare finds new, closed and unchanged holes, and regressions of locked rules.
func Compare(old, now []rules.Finding, locked map[string]bool) SwitchReport {
	oldK, newK := map[fk]bool{}, map[fk]bool{}
	for _, f := range old {
		oldK[fk{f.RuleID, f.Resource, f.Detail}] = true
	}
	var rep SwitchReport
	seen := map[fk]bool{}
	for _, f := range now {
		k := fk{f.RuleID, f.Resource, f.Detail}
		newK[k] = true
		if seen[k] {
			continue
		}
		seen[k] = true
		if oldK[k] {
			rep.Unchanged = append(rep.Unchanged, f)
		} else {
			rep.New = append(rep.New, f)
		}
	}
	seen = map[fk]bool{}
	for _, f := range old {
		k := fk{f.RuleID, f.Resource, f.Detail}
		if !newK[k] && !seen[k] {
			seen[k] = true
			rep.Resolved = append(rep.Resolved, f)
		}
	}
	for _, f := range now {
		if locked[f.RuleID] {
			rep.Regressions = append(rep.Regressions, f)
		}
	}
	return rep
}

// LoadLock reads locked rules (missing file = none).
func LoadLock(path string) map[string]bool {
	out := map[string]bool{}
	raw, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	var v struct {
		Locked []string `json:"locked_rules"`
	}
	_ = json.Unmarshal(raw, &v)
	for _, r := range v.Locked {
		out[r] = true
	}
	return out
}

// SaveLock writes locked rules, sorted.
func SaveLock(locked map[string]bool, path string) error {
	l := []string{}
	for r := range locked {
		l = append(l, r)
	}
	sort.Strings(l)
	raw, _ := json.MarshalIndent(map[string]any{"locked_rules": l}, "", "  ")
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}

// Lockable: rules that fired before and are completely gone now.
func Lockable(before, after []rules.Finding) map[string]bool {
	now := map[string]bool{}
	for _, f := range after {
		now[f.RuleID] = true
	}
	out := map[string]bool{}
	for _, f := range before {
		if !now[f.RuleID] {
			out[f.RuleID] = true
		}
	}
	return out
}
