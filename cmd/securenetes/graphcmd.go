package main

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/mzpworkspace/securenetes/internal/graph"
	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/license"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

func jsonOut(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func graphOf(docs []k8s.Doc) [][]string { return graph.AttackPaths(graph.Build(docs), 50) }

// graphCmd prints the infra graph and attack paths (machine readable).
func cmdGraph(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"json"}, minPos: 1, usage: "securenetes graph PATH..."}, args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("json"); err != nil {
		return 0, err
	}
	docs, err := c.loadDocs(o.pos)
	if err != nil {
		return 0, err
	}
	g := graph.Build(docs)
	stdout := c.stdout
	type node struct{ ID, Kind string }
	var nodes []node
	for _, n := range g.NodeOrder {
		nodes = append(nodes, node{n, g.Nodes[n]})
	}
	var edges [][3]string
	for _, e := range g.Edges {
		edges = append(edges, [3]string{e.Src, e.Dst, e.Label})
	}
	paths := graph.AttackPaths(g, 50)
	if paths == nil {
		paths = [][]string{}
	}
	jsonOut(stdout, map[string]any{"nodes": nodes, "edges": edges, "attack_paths": paths})
	return 0, nil
}

func cmdChokepoints(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"json"}, minPos: 1, usage: "securenetes chokepoints PATH... [--json]"}, args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("intel"); err != nil {
		return 0, err
	}
	docs, err := c.loadDocs(o.pos)
	if err != nil {
		return 0, err
	}
	ent, stdout, asJSON := c.ent, c.stdout, o.b["json"]
	res := graph.ChokePoints(graph.Build(docs), rules.Scan(docs, nil))
	if !ent.Allows("chokepoints") && res.Paths > 0 {
		fmt.Fprintf(stdout, "%d fix(es) would close all %d attack paths.\n\n", len(res.Actions), res.Paths)
		fmt.Fprintf(stdout, "SOLUTION: upgrade to %s to see exactly which fixes, and apply them with `securenetes fix`.\n",
			license.CheapestPlanWith("chokepoints"))
		return 0, nil
	}
	if asJSON {
		jsonOut(stdout, res)
		return 0, nil
	}
	if res.Paths == 0 {
		fmt.Fprintln(stdout, "No attack paths from the internet: nothing to cut.")
		return 0, nil
	}
	plural := "es"
	if len(res.Actions) == 1 {
		plural = ""
	}
	fmt.Fprintf(stdout, "SOLUTION: %d fix%s close all %d attack paths:\n\n", len(res.Actions), plural, res.Paths)
	for i, f := range res.Actions {
		tag, rule := "manual", f.Rule
		if f.AutoFix {
			tag = "auto-fix"
		}
		if rule == "" {
			rule = "link"
		}
		fmt.Fprintf(stdout, "  %d. %s %s (%s): %s\n", i+1, rule, f.Resource, tag, f.How)
	}
	fmt.Fprintln(stdout, "\nChoke points (most paths broken first):")
	for _, p := range res.ChokePoints {
		fmt.Fprintf(stdout, "  %s -[%s]-> %s: breaks %d path(s), cost %d\n", p.Edge[0], p.Link, p.Edge[1], p.BreaksPaths, p.Cost)
	}
	return 0, nil
}
