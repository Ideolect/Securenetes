// Package intel is Securenetes' cyber intelligence: ATT&CK techniques in every domain, 133+ red-team tools,
// and for every technique the heal layers that close, lock, contain, shield, detect and respond to it.
//
// For every technique, against one company's findings:
//
//	open    a finding in this infra gives the attacker the precondition -> heal list
//	closed  Securenetes checks the precondition and found nothing
//	gap     no rule checks it yet (shown so coverage is honest)
package intel

import (
	_ "embed"
	"encoding/json"
	"sort"
	"strings"

	"github.com/mzpworkspace/securenetes/internal/graph"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

//go:embed data/intel.json
var raw []byte

// Technique is one ATT&CK technique.
type Technique struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Tactic    string   `json:"tactic"`
	BlockedBy []string `json:"blocked_by"`
	Approach  string   `json:"approach"`
	Detect    string   `json:"detect"`
	Gap       string   `json:"gap"`
	Hops      []string `json:"hops"`
	Domain    string   `json:"domain"`
}

// HealTool is one defensive tool.
type HealTool struct {
	Name  string `json:"name"`
	Layer string `json:"layer"`
	URL   string `json:"url"`
	Note  string `json:"note"`
}

// Tool is one attacker tool.
type Tool struct {
	Name       string   `json:"name"`
	Tactic     string   `json:"tactic"`
	Scope      string   `json:"scope"`
	Techniques []string `json:"techniques"`
	URL        string   `json:"url,omitempty"`
	Pack       string   `json:"pack,omitempty"`
}

var data struct {
	Source        string                `json:"source"`
	SourceEntries int                   `json:"source_entries"`
	Stages        []string              `json:"stages"`
	Techniques    []Technique           `json:"techniques"`
	HealTools     []HealTool            `json:"heal_tools"`
	TechHeal      map[string][][]string `json:"tech_heal"`
	TechHealOrder []string              `json:"tech_heal_order"`
	ExtraAttack   []Tool                `json:"extra_attack_tools"`
	Tools         []Tool                `json:"tools"`
}

// Exported views of the knowledge.
var (
	Source        string
	SourceEntries int
	Stages        []string
	Techniques    []*Technique
	ByID          = map[string]*Technique{}
	HealTools     = map[string]HealTool{}
	TechHeal      = map[string][][]string{} // technique -> [tool, mode, autonomy, how]
	Tools         []Tool                    // A-poc list
	ExtraAttack   []Tool                    // recon, fuzzing, exploit development
	CatalogTools  []Tool                    // from catalog packs
)

func init() {
	if err := json.Unmarshal(raw, &data); err != nil {
		panic("intel data: " + err.Error())
	}
	Source, SourceEntries, Stages = data.Source, data.SourceEntries, data.Stages
	for i := range data.Techniques {
		t := &data.Techniques[i]
		Techniques = append(Techniques, t)
		ByID[t.ID] = t
	}
	for _, h := range data.HealTools {
		HealTools[h.Name] = h
	}
	TechHeal = data.TechHeal
	Tools, ExtraAttack = data.Tools, data.ExtraAttack
	if err := LoadCatalogs(); err != nil {
		panic(err.Error())
	}
}

var sev = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// StageOf places a heal tool in the loop.
func StageOf(tool, mode string) string {
	switch tool {
	case "Securenetes fix":
		return "close"
	case "Securenetes gate", "Kyverno":
		return "lock"
	case "NetworkPolicy", "Network segmentation (VLAN)", "Host firewall":
		return "contain"
	}
	switch mode {
	case "prevent":
		return "shield"
	case "detect":
		return "detect"
	}
	return "respond"
}

// Layer is one heal step for a technique.
type Layer struct {
	Stage     string `json:"stage"`
	Tool      string `json:"tool"`
	Layer     string `json:"layer"`
	Mode      string `json:"mode"`
	Autonomy  string `json:"autonomy"`
	How       string `json:"how"`
	URL       string `json:"url"`
	Technique string `json:"technique,omitempty"`
}

func stageIndex(s string) int {
	for i, x := range Stages {
		if x == s {
			return i
		}
	}
	return len(Stages)
}

// LayersFor returns a technique's heal layers, close first, respond last.
func LayersFor(id string) []Layer {
	out := []Layer{}
	for _, l := range TechHeal[id] {
		t := HealTools[l[0]]
		out = append(out, Layer{Stage: StageOf(l[0], l[1]), Tool: l[0], Layer: t.Layer, Mode: l[1], Autonomy: l[2],
			How: l[3], URL: t.URL})
	}
	sort.SliceStable(out, func(i, j int) bool { return stageIndex(out[i].Stage) < stageIndex(out[j].Stage) })
	return out
}

// HealPlan groups every layer needed for the open techniques by stage, de-duplicated by (tool, what).
func HealPlan(open []string) map[string][]Layer {
	plan := map[string][]Layer{}
	for _, s := range Stages {
		plan[s] = []Layer{}
	}
	seen := map[[2]string]bool{}
	for _, id := range open {
		for _, h := range LayersFor(id) {
			k := [2]string{h.Tool, h.How}
			if !seen[k] {
				seen[k] = true
				h.Technique = id
				plan[h.Stage] = append(plan[h.Stage], h)
			}
		}
	}
	return plan
}

func has(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// ToolsFor lists every attacker tool that uses a technique (case-insensitive sort).
func ToolsFor(id string) []string {
	set := map[string]bool{}
	for _, group := range [][]Tool{Tools, ExtraAttack, CatalogTools} {
		for _, t := range group {
			if has(t.Techniques, id) {
				set[t.Name] = true
			}
		}
	}
	out := []string{}
	for n := range set {
		out = append(out, n)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i]), strings.ToLower(out[j])
		if a != b {
			return a < b
		}
		return out[i] < out[j]
	})
	return out
}

// Enabler is a finding that opens a technique.
type Enabler struct {
	Rule     string `json:"rule"`
	Resource string `json:"resource"`
	Detail   string `json:"detail"`
}

// Manual is a rule a person must fix.
type Manual struct {
	Rule     string `json:"rule"`
	Solution string `json:"solution"`
}

// Row is one technique judged against one company.
type Row struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Tactic      string    `json:"tactic"`
	Status      string    `json:"status"`
	Approach    string    `json:"approach"`
	EnabledBy   []Enabler `json:"enabled_by"`
	HealAuto    []string  `json:"heal_auto"`
	HealManual  []Manual  `json:"heal_manual"`
	Detect      string    `json:"detect"`
	Gap         string    `json:"gap"`
	MaxSeverity string    `json:"max_severity"`
	Tools       []string  `json:"tools"`
	HealLayers  []Layer   `json:"heal_layers"`
}

// Analyze judges every technique against the findings.
func Analyze(findings []rules.Finding) []Row {
	byRule := map[string][]rules.Finding{}
	for _, f := range findings {
		byRule[f.RuleID] = append(byRule[f.RuleID], f)
	}
	rows := []Row{}
	for _, t := range Techniques {
		seen := map[[2]string]bool{}
		var enabling []rules.Finding
		for _, r := range t.BlockedBy {
			for _, f := range byRule[r] {
				k := [2]string{f.RuleID, f.Resource}
				if !seen[k] {
					seen[k] = true
					enabling = append(enabling, f)
				}
			}
		}
		status := "closed"
		if len(t.BlockedBy) == 0 {
			status = "gap"
		} else if len(enabling) > 0 {
			status = "open"
		}
		hit := map[string]bool{}
		for _, f := range enabling {
			hit[f.RuleID] = true
		}
		var hitIDs []string
		for r := range hit {
			hitIDs = append(hitIDs, r)
		}
		sort.Strings(hitIDs)
		row := Row{ID: t.ID, Name: t.Name, Tactic: t.Tactic, Status: status, Approach: t.Approach,
			EnabledBy: []Enabler{}, HealAuto: []string{}, HealManual: []Manual{}, Detect: t.Detect, Gap: t.Gap,
			Tools: ToolsFor(t.ID), HealLayers: LayersFor(t.ID)}
		for _, f := range enabling {
			row.EnabledBy = append(row.EnabledBy, Enabler{f.RuleID, f.Resource, f.Detail})
			if sev[f.Severity] > sev[row.MaxSeverity] || row.MaxSeverity == "" {
				row.MaxSeverity = f.Severity
			}
		}
		for _, r := range hitIDs {
			if rule := rules.ByID[r]; rule != nil && rule.Fix != nil {
				row.HealAuto = append(row.HealAuto, r)
			} else if rule != nil {
				row.HealManual = append(row.HealManual, Manual{r, rule.Solution})
			}
		}
		rows = append(rows, row)
	}
	order := map[string]int{"open": 0, "gap": 1, "closed": 2}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if order[a.Status] != order[b.Status] {
			return order[a.Status] < order[b.Status]
		}
		if sev[a.MaxSeverity] != sev[b.MaxSeverity] {
			return sev[a.MaxSeverity] > sev[b.MaxSeverity]
		}
		return a.ID < b.ID
	})
	return rows
}

// Hop names the ATT&CK techniques behind one hop of an attack path.
type Hop struct {
	From       string   `json:"from"`
	To         string   `json:"to"`
	Edge       string   `json:"edge"`
	Techniques []string `json:"techniques"`
}

// ExplainPath names the technique behind each hop.
func ExplainPath(path []string, labels map[[2]string]string) []Hop {
	hops := []Hop{}
	for i := 0; i+1 < len(path); i++ {
		a, b := path[i], path[i+1]
		label := labels[[2]string{a, b}]
		techs := []string{}
		if a == graph.Internet && label == "is granted" {
			techs = []string{"T1133", "T1078"}
		} else {
			for _, t := range Techniques {
				if has(t.Hops, label) {
					techs = append(techs, t.ID)
				}
			}
		}
		hops = append(hops, Hop{a, b, label, techs})
	}
	return hops
}

// ToolReport says what one attacker tool could do here.
type ToolReport struct {
	Tool       string `json:"tool"`
	Tactic     string `json:"tactic"`
	Scope      string `json:"scope"`
	Techniques []Row  `json:"techniques"`
}

// FindTool looks a tool up by name (case-insensitive) in every list.
func FindTool(name string) (Tool, bool) {
	for _, t := range Tools {
		if strings.EqualFold(t.Name, name) {
			return t, true
		}
	}
	for _, t := range ExtraAttack {
		if strings.EqualFold(t.Name, name) {
			t.Tactic = "Reconnaissance / Initial Access"
			if t.Scope == "exploit-dev" {
				t.Tactic = "Exploit development"
			}
			return t, true
		}
	}
	for _, t := range CatalogTools {
		if strings.EqualFold(t.Name, name) {
			return t, true
		}
	}
	return Tool{}, false
}

// Report builds a tool report against findings.
func Report(name string, findings []rules.Finding) (ToolReport, bool) {
	t, ok := FindTool(name)
	if !ok {
		return ToolReport{}, false
	}
	rows := map[string]Row{}
	for _, r := range Analyze(findings) {
		rows[r.ID] = r
	}
	rep := ToolReport{Tool: t.Name, Tactic: t.Tactic, Scope: t.Scope, Techniques: []Row{}}
	for _, id := range t.Techniques {
		rep.Techniques = append(rep.Techniques, rows[id])
	}
	return rep, true
}

// Coverage is the scoreboard of tools against heal plans and detection.
type Coverage struct {
	SourceEntries            int                 `json:"source_entries"`
	UniqueTools              int                 `json:"unique_tools"`
	ByScope                  map[string]int      `json:"by_scope"`
	ToolsWithHealPlan        int                 `json:"tools_with_heal_plan"`
	CatalogPacks             map[string]int      `json:"catalog_packs"`
	CatalogTools             int                 `json:"catalog_tools"`
	CatalogToolsWithHealPlan int                 `json:"catalog_tools_with_heal_plan"`
	K8sFullyMapped           []string            `json:"k8s_tools_fully_mapped"`
	K8sWithGaps              []string            `json:"k8s_tools_with_gaps"`
	WaitsForCollector        map[string][]string `json:"detection_waits_for_collector"`
}

func allHealed(ids []string) bool {
	if len(ids) == 0 {
		return false
	}
	for _, id := range ids {
		if len(TechHeal[id]) == 0 {
			return false
		}
	}
	return true
}

// ToolCoverage reports every tool: heal plan, detected today, or waiting for a collector.
func ToolCoverage() Coverage {
	c := Coverage{SourceEntries: SourceEntries, UniqueTools: len(Tools), ByScope: map[string]int{},
		CatalogPacks: map[string]int{}, K8sFullyMapped: []string{}, K8sWithGaps: []string{},
		WaitsForCollector: map[string][]string{}}
	waiting := map[string]map[string]bool{}
	for _, t := range Tools {
		c.ByScope[t.Scope]++
		if allHealed(t.Techniques) {
			c.ToolsWithHealPlan++
		}
		if len(t.Techniques) == 0 {
			continue
		}
		k8sGap := false
		for _, id := range t.Techniques {
			tech := ByID[id]
			if len(tech.BlockedBy) > 0 && tech.Gap == "" {
				continue
			}
			if tech.Domain != "kubernetes" {
				if waiting[tech.Domain] == nil {
					waiting[tech.Domain] = map[string]bool{}
				}
				waiting[tech.Domain][t.Name] = true
			} else {
				k8sGap = true
			}
		}
		if t.Scope == "k8s" {
			if k8sGap {
				c.K8sWithGaps = append(c.K8sWithGaps, t.Name)
			} else {
				c.K8sFullyMapped = append(c.K8sFullyMapped, t.Name)
			}
		}
	}
	sort.Strings(c.K8sFullyMapped)
	sort.Strings(c.K8sWithGaps)
	for d, set := range waiting {
		for n := range set {
			c.WaitsForCollector[d] = append(c.WaitsForCollector[d], n)
		}
		sort.Strings(c.WaitsForCollector[d])
	}
	for _, p := range Packs {
		c.CatalogPacks[p.Pack] = p.AttackTools
	}
	c.CatalogTools = len(CatalogTools)
	for _, t := range CatalogTools {
		if allHealed(t.Techniques) {
			c.CatalogToolsWithHealPlan++
		}
	}
	return c
}
