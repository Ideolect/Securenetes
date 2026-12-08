// Package report writes the pull-request comment: one Markdown report that leads with the fix.
package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/mzpworkspace/securenetes/internal/cicd"
	"github.com/mzpworkspace/securenetes/internal/deps"
	"github.com/mzpworkspace/securenetes/internal/graph"
	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

// Marker lets the CI integration find and update its own comment.
const Marker = "<!-- securenetes-report -->"

var icon = map[string]string{"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪", "info": "⚪"}

func rows(fs []rules.Finding, limit int) []string {
	out := []string{"| | Rule | Where | Solution | Problem |", "|---|---|---|---|---|"}
	for i, f := range fs {
		if i == limit {
			break
		}
		out = append(out, fmt.Sprintf("| %s | %s | `%s` | %s | %s |", icon[f.Severity], f.RuleID,
			strings.ReplaceAll(f.Resource, "|", "/"), f.Solution, f.Detail))
	}
	if len(fs) > limit {
		out = append(out, fmt.Sprintf("\n_…and %d more (see the job log / artifact)._", len(fs)-limit))
	}
	return out
}

// Options say what to scan.
type Options struct {
	K8s, CICD, Deps []string
	WithPaths       bool // paid: name the choke-point fixes
	Limit           int
	Lookup          deps.Lookup
	OnDocs          func([]k8s.Doc) error // plan limits
	Warn            io.Writer
}

// Build returns the Markdown report and every finding.
func Build(o Options) (string, []rules.Finding, error) {
	if o.Limit == 0 {
		o.Limit = 25
	}
	if o.Warn == nil {
		o.Warn = io.Discard
	}
	lines := []string{Marker, "## Securenetes"}
	var k8sF, ciF, depF []rules.Finding
	var choke *graph.Result
	if len(o.K8s) > 0 {
		docs := k8s.Load(o.K8s, o.Warn)
		if o.OnDocs != nil {
			if err := o.OnDocs(docs); err != nil {
				return "", nil, err
			}
		}
		k8sF = rules.Scan(docs, nil)
		g := graph.Build(docs)
		if len(graph.AttackPaths(g, 50)) > 0 {
			r := graph.ChokePoints(g, k8sF)
			choke = &r
		}
	}
	if len(o.CICD) > 0 {
		ciF = cicd.Scan(cicd.Load(o.CICD, o.Warn))
	}
	if len(o.Deps) > 0 {
		depF, _, _ = deps.Scan(o.Deps, o.Lookup, o.Warn)
	}
	all := append(append(append([]rules.Finding{}, k8sF...), ciF...), depF...)
	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if rules.SeverityOrder[a.Severity] != rules.SeverityOrder[b.Severity] {
			return rules.SeverityOrder[a.Severity] > rules.SeverityOrder[b.Severity]
		}
		return a.RuleID < b.RuleID
	})
	if len(all) == 0 {
		lines = append(lines, "✅ No holes found in the scanned Kubernetes manifests, pipelines and dependencies.")
		return strings.Join(lines, "\n") + "\n", all, nil
	}
	fixable, severe := 0, 0
	for _, f := range all {
		if f.Fixable {
			fixable++
		}
		if f.Severity == "critical" || f.Severity == "high" {
			severe++
		}
	}
	lines = append(lines, fmt.Sprintf("**%d holes** (%d critical/high). **%d can be fixed automatically** with "+
		"`securenetes fix` / `securenetes cicd --fix`.", len(all), severe, fixable))
	if choke != nil && o.WithPaths {
		lines = append(lines, "", fmt.Sprintf("### Solution first: %d fix(es) close all %d attack paths", len(choke.Actions), choke.Paths))
		for i, a := range choke.Actions {
			tail := ""
			if a.AutoFix {
				tail = " _(auto-fix)_"
			}
			lines = append(lines, fmt.Sprintf("%d. **%s** `%s`: %s%s", i+1, a.Rule, a.Resource, a.How, tail))
		}
	} else if choke != nil {
		lines = append(lines, "", fmt.Sprintf("### %d attack paths from the internet", choke.Paths),
			fmt.Sprintf("**%d fix(es) would close all of them.** A paid plan shows exactly which ones "+
				"and applies them as a verified fix pull request.", len(choke.Actions)))
	}
	if len(k8sF) > 0 {
		lines = append(append(lines, "", fmt.Sprintf("### Kubernetes (%d)", len(k8sF))), rows(k8sF, o.Limit)...)
	}
	if len(ciF) > 0 {
		lines = append(append(lines, "", fmt.Sprintf("### CI/CD pipelines (%d)", len(ciF))), rows(ciF, o.Limit)...)
	}
	if len(depF) > 0 {
		lines = append(append(lines, "", fmt.Sprintf("### Dependencies (%d)", len(depF))), rows(depF, o.Limit)...)
	}
	lines = append(lines, "", "<sub>Holes that a fix closed are locked: if they come back, this check fails.</sub>")
	return strings.Join(lines, "\n") + "\n", all, nil
}
