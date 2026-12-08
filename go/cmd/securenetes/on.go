package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mzpworkspace/securenetes/go/internal/license"
	"github.com/mzpworkspace/securenetes/go/internal/pack"
	"github.com/mzpworkspace/securenetes/go/internal/rules"
)

type stage struct {
	Name    string   `json:"name"`
	Status  string   `json:"status"` // done | skipped | failed | plan (needs a higher plan) | porting
	Summary string   `json:"summary"`
	Detail  []string `json:"detail,omitempty"`
}

type onResult struct {
	Profile string                    `json:"profile"`
	Plan    string                    `json:"plan"`
	Packs   map[string]map[string]any `json:"packs"`
	Stages  []stage                   `json:"stages"`
}

// on: switch Securenetes on. One plugin, many packs: analyze, select the packs that fit, scan, heal a copy, lock.
func on(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("on", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "securenetes-healed", "where the healed copy goes")
	asJSON := fs.Bool("json", false, "machine-readable output")
	lic := fs.String("license", "", "licence token or file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "SOLUTION: point it at the company's repo or folder, e.g. `securenetes on .`")
		return 2
	}
	roots := fs.Args()
	ent := license.Load(*lic)
	r := onResult{Plan: ent.Plan, Packs: map[string]map[string]any{}}
	add := func(s stage) { r.Stages = append(r.Stages, s) }

	// 1 ANALYZE + 2 SELECT: every pack claims the files that show it fits
	prof := pack.Analyze(roots)
	r.Profile = prof.Size
	sel := prof.Selected()
	if len(sel) == 0 {
		add(stage{"analyze", "failed", "nothing Securenetes can read here (Kubernetes YAML, pipelines, lockfiles, " +
			"Terraform, AD exports)", nil})
		return finish(r, *asJSON, stdout)
	}
	var names, ready, waiting []string
	for _, p := range sel {
		names = append(names, p.Name())
		info := map[string]any{"status": p.Status(), "evidence": prof.Evidence[p.Name()]}
		if n := pack.Needs(p); n != "" {
			info["collector"] = n
		}
		r.Packs[p.Name()] = info
		if p.Status() == pack.Ready {
			ready = append(ready, p.Name())
		} else {
			waiting = append(waiting, p.Name()+" ("+p.Status()+")")
		}
	}
	add(stage{"analyze", "done", fmt.Sprintf("infra profile %s: %s", prof.Size, strings.Join(names, ", ")), nil})
	sum := "packs on: " + strings.Join(ready, ", ")
	if len(waiting) > 0 {
		sum += "; detected, not in this binary yet: " + strings.Join(waiting, ", ")
	}
	add(stage{"select", "done", sum, nil})

	// 3 SCAN
	var all []rules.Finding
	var parts []string
	for _, p := range sel {
		if p.Status() != pack.Ready {
			continue
		}
		f, err := p.Scan(roots)
		if err != nil {
			add(stage{"scan", "failed", p.Name() + ": " + err.Error(), nil})
			return finish(r, *asJSON, stdout)
		}
		all = append(all, f...)
		parts = append(parts, fmt.Sprintf("%d %s", len(f), p.Name()))
	}
	add(stage{"scan", "done", strings.Join(parts, ", ") + " holes", nil})

	// 4 HEAL (a copy; originals untouched)
	fixable := 0
	for _, f := range all {
		if f.Fixable {
			fixable++
		}
	}
	if !ent.Allows("fix") {
		add(stage{"heal", "plan", fmt.Sprintf("%d holes can be healed automatically: %s plan and up", fixable,
			license.CheapestPlanWith("fix")), nil})
		return finish(r, *asJSON, stdout)
	}
	healedIDs := map[string]bool{}
	stillIDs := map[string]bool{}
	var healed, manual int
	var manualDetail []string
	for _, p := range sel {
		if p.Status() != pack.Ready {
			continue
		}
		h, err := p.Heal(roots, *out)
		if err != nil {
			add(stage{"heal", "failed", p.Name() + ": " + err.Error(), nil})
			return finish(r, *asJSON, stdout)
		}
		healed += len(h.Healed)
		manual += len(h.Manual)
		for _, f := range h.Healed {
			healedIDs[f.RuleID] = true
		}
		for _, f := range h.Manual {
			stillIDs[f.RuleID] = true
			if len(manualDetail) < 8 && !f.Fixable {
				manualDetail = append(manualDetail, f.RuleID+" "+f.Resource+": "+f.Solution)
			}
		}
	}
	add(stage{"heal", "done", fmt.Sprintf("healed %d holes in %s (re-scanned); %d need a person", healed, *out, manual),
		manualDetail})

	// 5 MIRROR: the real-API-server twin and Docker attack/heal are being ported into this binary
	add(stage{"mirror", "porting", "mirror test is in the Python CLI today (`securenetes on --apply` there); " +
		"this binary will run it next", nil})

	// 6 LOCK: rules the heal closed completely
	if !ent.Allows("lock") {
		add(stage{"lock", "plan", "locking closed holes: " + license.CheapestPlanWith("lock") + " plan and up", nil})
	} else {
		var locked []string
		for id := range healedIDs {
			if !stillIDs[id] {
				locked = append(locked, id)
			}
		}
		sort.Strings(locked)
		path := filepath.Join(*out, ".securenetes-lock.json")
		raw, _ := json.MarshalIndent(map[string]any{"locked_rules": locked}, "", "  ")
		if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
			add(stage{"lock", "failed", err.Error(), nil})
		} else {
			add(stage{"lock", "done", fmt.Sprintf("locked %d rules in %s", len(locked), path), locked})
		}
	}
	add(stage{"apply", "skipped", "real files change only after the heal passes the mirror", nil})
	return finish(r, *asJSON, stdout)
}

func finish(r onResult, asJSON bool, w io.Writer) int {
	failed := false
	for _, s := range r.Stages {
		failed = failed || s.Status == "failed"
	}
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(r)
	} else {
		var first *stage
		for i := range r.Stages {
			if s := r.Stages[i].Status; s == "failed" || s == "plan" {
				first = &r.Stages[i]
				break
			}
		}
		switch {
		case first != nil && first.Status == "plan":
			fmt.Fprintf(w, "SOLUTION: %s. Upgrade at /pricing.\n", first.Summary)
		case first != nil:
			fmt.Fprintf(w, "SOLUTION: %s.\n", first.Summary)
		default:
			fmt.Fprintln(w, "SOLUTION: review the healed copy, then apply it after the mirror test.")
		}
		marks := map[string]string{"done": "OK  ", "skipped": "--  ", "failed": "FAIL", "plan": "PLAN", "porting": "NEXT"}
		for _, s := range r.Stages {
			fmt.Fprintf(w, "  %s %-8s %s\n", marks[s.Status], s.Name, s.Summary)
			for _, d := range s.Detail {
				fmt.Fprintf(w, "             %s\n", d)
			}
		}
	}
	if failed {
		return 1
	}
	return 0
}
