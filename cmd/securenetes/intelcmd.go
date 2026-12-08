package main

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/mzpworkspace/securenetes/internal/coverage"
	"github.com/mzpworkspace/securenetes/internal/graph"
	"github.com/mzpworkspace/securenetes/internal/intel"
	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

// multi is a repeatable / multi-value flag: --tool A B C is passed as --tool A --tool B ... or after "--tool".
type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// splitToolArgs lets `--tool A B C path/` work: names after --tool up to the next flag; a trailing name that is
// an existing path stays a path.
func splitToolArgs(args []string) (rest []string, tools []string) {
	for i := 0; i < len(args); i++ {
		if args[i] == "--tool" {
			for i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				if _, ok := intel.FindTool(args[i+1]); !ok && exists(args[i+1]) {
					break
				}
				tools = append(tools, args[i+1])
				i++
			}
			continue
		}
		rest = append(rest, args[i])
	}
	return rest, tools
}

func printTechnique(w io.Writer, t intel.Row) {
	fmt.Fprintf(w, "[%-6s] %s %s (%s)\n", strings.ToUpper(t.Status), t.ID, t.Name, t.Tactic)
	if t.Status == "open" {
		if len(t.HealAuto) > 0 {
			fmt.Fprintf(w, "    HEAL:     auto-fix %s (`securenetes fix`)\n", strings.Join(t.HealAuto, ", "))
		} else {
			fmt.Fprintln(w, "    HEAL:     manual fixes below")
		}
		for _, m := range t.HealManual {
			fmt.Fprintf(w, "              %s: %s\n", m.Rule, m.Solution)
		}
		fmt.Fprintf(w, "    attacker: %s\n", t.Approach)
		var en []string
		for i, e := range t.EnabledBy {
			if i == 4 {
				break
			}
			en = append(en, e.Rule+" "+e.Resource)
		}
		more := ""
		if len(t.EnabledBy) > 4 {
			more = " ..."
		}
		fmt.Fprintf(w, "    enabled by: %s%s\n", strings.Join(en, "; "), more)
		if len(t.Tools) > 0 {
			tl := t.Tools
			if len(tl) > 6 {
				tl = tl[:6]
			}
			fmt.Fprintf(w, "    tools:    %s\n", strings.Join(tl, ", "))
		}
		fmt.Fprintf(w, "    detect:   %s\n", t.Detect)
		for _, h := range t.HealLayers {
			if h.Tool != "Securenetes fix" {
				fmt.Fprintf(w, "    layer:    %s [%s, %s, %s]: %s\n", h.Tool, h.Layer, h.Mode, h.Autonomy, h.How)
			}
		}
	} else if t.Status == "gap" {
		fmt.Fprintf(w, "    not checked yet: %s\n", t.Gap)
	}
	fmt.Fprintln(w)
}

func printPlan(w io.Writer, plan map[string][]intel.Layer, onlyFilled bool) {
	n := 0
	for i, stage := range intel.Stages {
		if len(plan[stage]) == 0 {
			continue
		}
		n++
		idx := i + 1
		if onlyFilled {
			idx = n
		}
		fmt.Fprintf(w, "%d. %s\n", idx, strings.ToUpper(stage))
		for _, h := range plan[stage] {
			fmt.Fprintf(w, "   - %s [%s]: %s (%s)\n", h.Tool, h.Autonomy, h.How, h.Technique)
		}
	}
}

func cmdIntel(c *ctx, args []string) (int, error) {
	args, toolNames := splitToolArgs(args)
	o, err := parse(spec{bools: []string{"json", "tools", "heal"}}, args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("intel"); err != nil {
		return 0, err
	}
	stdout, stderr := c.stdout, c.stderr
	asJSON, tools, heal := o.b["json"], o.b["tools"], o.b["heal"]
	paths := o.pos
	_ = stderr
	if heal && len(paths) > 0 {
		var open []string
		docs, err := c.loadDocs(paths)
		if err != nil {
			return 0, err
		}
		for _, r := range intel.Analyze(rules.Scan(docs, nil)) {
			if r.Status == "open" {
				open = append(open, r.ID)
			}
		}
		plan := intel.HealPlan(open)
		if asJSON {
			jsonOut(stdout, plan)
			return 0, nil
		}
		fmt.Fprintf(stdout, "Heal plan for %d open techniques (close first, respond last):\n\n", len(open))
		printPlan(stdout, plan, false)
		return 0, nil
	}
	if heal {
		type row struct {
			Technique string        `json:"technique"`
			Name      string        `json:"name"`
			Layers    []intel.Layer `json:"layers"`
		}
		var rows []row
		healed := 0
		for _, t := range intel.Techniques {
			l := intel.LayersFor(t.ID)
			rows = append(rows, row{t.ID, t.Name, l})
			if len(l) > 0 {
				healed++
			}
		}
		if asJSON {
			jsonOut(stdout, rows)
			return 0, nil
		}
		for _, r := range rows {
			fmt.Fprintf(stdout, "%s %s\n", r.Technique, r.Name)
			for _, h := range r.Layers {
				fmt.Fprintf(stdout, "    %-8s %-8s %s (%s): %s\n", h.Stage, h.Autonomy, h.Tool, h.Layer, h.How)
			}
		}
		fmt.Fprintf(stdout, "\n%d/%d techniques have heal layers.\n", healed, len(rows))
		return 0, nil
	}
	if tools {
		cov := intel.ToolCoverage()
		if asJSON {
			jsonOut(stdout, cov)
			return 0, nil
		}
		fmt.Fprintf(stdout, "%d tools (%d entries) from %s\n", cov.UniqueTools, cov.SourceEntries, intel.Source)
		type kv struct {
			k string
			v int
		}
		var scopes []kv
		for k, v := range cov.ByScope {
			scopes = append(scopes, kv{k, v})
		}
		sort.SliceStable(scopes, func(i, j int) bool {
			if scopes[i].v != scopes[j].v {
				return scopes[i].v > scopes[j].v
			}
			return scopes[i].k < scopes[j].k
		})
		for _, s := range scopes {
			fmt.Fprintf(stdout, "  %-11s %d\n", s.k, s.v)
		}
		fmt.Fprintf(stdout, "\nTools with a heal plan: %d/%d\n", cov.ToolsWithHealPlan, cov.UniqueTools)
		fmt.Fprintf(stdout, "Kubernetes tools also detected by Securenetes rules today: %d\n", len(cov.K8sFullyMapped))
		var packs []string
		for _, p := range intel.Packs {
			packs = append(packs, fmt.Sprintf("%s %d", p.Pack, p.AttackTools))
		}
		fmt.Fprintf(stdout, "Catalog packs (grow without code): %s; with heal plan: %d/%d\n", strings.Join(packs, ", "),
			cov.CatalogToolsWithHealPlan, cov.CatalogTools)
		var domains []string
		for d := range cov.WaitsForCollector {
			domains = append(domains, d)
		}
		sort.Strings(domains)
		for _, d := range domains {
			fmt.Fprintf(stdout, "  detection waits for the %s collector: %d tools\n", d, len(cov.WaitsForCollector[d]))
		}
		return 0, nil
	}
	if len(paths) == 0 && len(toolNames) == 0 {
		return 0, refuse("give manifest folders, e.g. `securenetes intel k8s/`, or use --tools.", "nothing to analyse.")
	}
	var docs []k8s.Doc
	if len(paths) > 0 {
		if docs, err = c.loadDocs(paths); err != nil {
			return 0, err
		}
	}
	findings := rules.Scan(docs, nil)
	if len(toolNames) > 0 {
		var reps []intel.ToolReport
		for _, n := range toolNames {
			r, ok := intel.Report(n, findings)
			if !ok {
				return 0, refuse("run `securenetes intel --tools --json` for known names.", fmt.Sprintf("unknown tool '%s'.", n))
			}
			reps = append(reps, r)
		}
		var open []string
		seen := map[string]bool{}
		for _, r := range reps {
			for _, t := range r.Techniques {
				if t.Status != "blocked" && !seen[t.ID] {
					seen[t.ID] = true
					open = append(open, t.ID)
				}
			}
		}
		plan := intel.HealPlan(open)
		if asJSON {
			if len(reps) == 1 {
				jsonOut(stdout, reps[0])
			} else {
				jsonOut(stdout, map[string]any{"tools": reps, "heal_plan": plan})
			}
			return 0, nil
		}
		if len(reps) > 1 {
			fmt.Fprintf(stdout, "SOLUTION: one heal plan against %d tools together (%d techniques not blocked yet), close first, respond last:\n",
				len(reps), len(open))
			printPlan(stdout, plan, true)
			fmt.Fprintln(stdout)
		}
		for _, r := range reps {
			fmt.Fprintf(stdout, "%s (%s, scope: %s)\n", r.Tool, r.Tactic, r.Scope)
			for _, t := range r.Techniques {
				printTechnique(stdout, t)
				if len(reps) == 1 {
					for _, h := range intel.LayersFor(t.ID) {
						fmt.Fprintf(stdout, "    heal %-8s %-8s %s: %s\n", h.Stage, h.Autonomy, h.Tool, h.How)
					}
				}
			}
		}
		return 0, nil
	}
	rows := intel.Analyze(findings)
	g := graph.Build(docs)
	labels := map[[2]string]string{}
	for _, e := range g.Edges {
		if _, ok := labels[[2]string{e.Src, e.Dst}]; !ok {
			labels[[2]string{e.Src, e.Dst}] = e.Label
		}
	}
	type pathOut struct {
		Path []string    `json:"path"`
		Hops []intel.Hop `json:"hops"`
	}
	paths2 := []pathOut{}
	for _, p := range graph.AttackPaths(g, 50) {
		paths2 = append(paths2, pathOut{p, intel.ExplainPath(p, labels)})
	}
	if asJSON {
		jsonOut(stdout, map[string]any{"techniques": rows, "attack_paths": paths2})
		return 0, nil
	}
	var open []intel.Row
	closed, gap := 0, 0
	for _, r := range rows {
		switch r.Status {
		case "open":
			open = append(open, r)
		case "closed":
			closed++
		case "gap":
			gap++
		}
	}
	fmt.Fprintf(stdout, "%d ATT&CK techniques are open in this infra (%d closed, %d not checked yet)\n\n", len(open), closed, gap)
	for _, t := range open {
		printTechnique(stdout, t)
	}
	if len(paths2) > 0 {
		fmt.Fprintln(stdout, "Attack paths, hop by hop:")
		for _, p := range paths2 {
			parts := []string{p.Path[0]}
			for _, h := range p.Hops {
				tag := strings.Join(h.Techniques, "/")
				if tag == "" {
					tag = h.Edge
				}
				parts = append(parts, fmt.Sprintf("%s [%s]", h.To, tag))
			}
			fmt.Fprintf(stdout, "  %s\n", strings.Join(parts, "  ->  "))
		}
	}
	return 0, nil
}

func cmdCoverage(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"json", "cicd"}}, args, nil)
	if err != nil {
		return 0, err
	}
	stdout, asJSON := c.stdout, o.b["json"]
	if o.b["cicd"] {
		return cicdCoverage(asJSON, stdout), nil
	}
	rows := coverage.Report()
	if asJSON {
		jsonOut(stdout, rows)
		return 0, nil
	}
	covered := 0
	for _, r := range rows {
		if len(r.Rules) > 0 {
			covered++
		}
	}
	fmt.Fprintf(stdout, "OWASP Kubernetes Top 10 (2022): %d/%d risks covered\n\n", covered, len(rows))
	for _, r := range rows {
		mark := "-- "
		if len(r.Rules) > 0 {
			mark = "OK "
		}
		fix := ""
		if len(r.AutoFix) > 0 {
			fix = "  auto-fix: " + strings.Join(r.AutoFix, ", ")
		}
		rl := strings.Join(r.Rules, ", ")
		if rl == "" {
			rl = "none"
		}
		fmt.Fprintf(stdout, "%s%s %s\n     rules: %s%s\n", mark, r.Risk, r.Title, rl, fix)
		if r.Engine != "" {
			fmt.Fprintf(stdout, "     engine: %s\n", r.Engine)
		}
	}
	return 0, nil
}
