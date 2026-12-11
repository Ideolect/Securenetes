// Package deps finds known-vulnerable packages in JavaScript, PHP and Python projects.
//
// Reads lockfiles (exact versions, no guessing): npm package-lock.json (v1-v3), Packagist composer.lock,
// PyPI requirements.txt (pinned ==), poetry.lock, Pipfile.lock. Advisories come from OSV (osv.dev); the
// lookup is pluggable (tests and air-gapped runs pass their own). Only names and versions leave the machine.
//
// Heal: pinned requirements.txt lines are bumped to the first fixed version inside the same major
// (auto-fix, verified by re-checking). npm and composer bumps are given as exact commands.
package deps

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/mzpworkspace/securenetes/internal/exploited"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

const (
	osvBatch = "https://api.osv.dev/v1/querybatch"
	osvVuln  = "https://api.osv.dev/v1/vulns/"
)

var skipDirs = map[string]bool{"node_modules": true, "vendor": true, ".git": true, ".venv": true, "venv": true,
	"__pycache__": true, ".securenetes": true} // .securenetes: Securenetes' own output (k8s.StateDir)

// Package is one pinned dependency.
type Package struct {
	Ecosystem string // npm | Packagist | PyPI
	Name      string
	Version   string
	Source    string
	Line      int // requirements.txt line, for the auto-fix
}

// Key identifies a package version.
func (p Package) Key() string { return p.Ecosystem + "|" + p.Name + "|" + p.Version }

// Advisory is one known hole.
type Advisory struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Summary  string   `json:"summary"`
	Severity string   `json:"severity"`
	Fixed    []string `json:"fixed"`
}

// Hits maps Package.Key() -> advisories.
type Hits map[string][]Advisory

// Lookup finds advisories for packages.
type Lookup func([]Package) (Hits, error)

// ---------- lockfile parsers ----------

func npm(path string) ([]Package, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var data struct {
		Packages     map[string]json.RawMessage `json:"packages"`
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, err
	}
	var order struct {
		Packages json.RawMessage `json:"packages"`
	}
	_ = json.Unmarshal(raw, &order)
	var pkgs []Package
	for _, key := range orderedKeys(order.Packages) { // lockfile v2/v3
		var meta map[string]any
		if key == "" || json.Unmarshal(data.Packages[key], &meta) != nil || meta == nil || truthy(meta["link"]) {
			continue
		}
		name, _ := meta["name"].(string)
		if name == "" {
			name = key[strings.LastIndex(key, "node_modules/")+len("node_modules/"):]
			if !strings.Contains(key, "node_modules/") {
				name = key
			}
		}
		if v := meta["version"]; truthy(v) {
			pkgs = append(pkgs, Package{"npm", name, fmt.Sprint(v), path, 0})
		}
	}
	if len(pkgs) == 0 { // lockfile v1
		var walk func(raw json.RawMessage)
		walk = func(raw json.RawMessage) {
			for _, name := range orderedKeys(raw) {
				var deps map[string]json.RawMessage
				_ = json.Unmarshal(raw, &deps)
				var meta map[string]any
				if json.Unmarshal(deps[name], &meta) != nil || meta == nil || !truthy(meta["version"]) {
					continue
				}
				pkgs = append(pkgs, Package{"npm", name, fmt.Sprint(meta["version"]), path, 0})
				var sub struct {
					Dependencies json.RawMessage `json:"dependencies"`
				}
				_ = json.Unmarshal(deps[name], &sub)
				walk(sub.Dependencies)
			}
		}
		var top struct {
			Dependencies json.RawMessage `json:"dependencies"`
		}
		_ = json.Unmarshal(raw, &top)
		walk(top.Dependencies)
	}
	return pkgs, nil
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case float64:
		return x != 0
	}
	return true
}

// orderedKeys returns a JSON object's keys in file order.
func orderedKeys(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	var keys []string
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return keys
		}
		keys = append(keys, t.(string))
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return keys
		}
	}
	return keys
}

func composer(path string) ([]Package, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var data map[string][]map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, err
	}
	var out []Package
	for _, key := range []string{"packages", "packages-dev"} {
		for _, p := range data[key] {
			if truthy(p["name"]) && truthy(p["version"]) {
				out = append(out, Package{"Packagist", fmt.Sprint(p["name"]), strings.TrimLeft(fmt.Sprint(p["version"]), "v"), path, 0})
			}
		}
	}
	return out, nil
}

var reqPin = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([A-Za-z0-9.!+_-]+)\s*(;.*)?(#.*)?$`)

func requirements(path string) ([]Package, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Package
	for i, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if m := reqPin.FindStringSubmatch(line); m != nil {
			out = append(out, Package{"PyPI", strings.ToLower(m[1]), m[3], path, i + 1})
		}
	}
	return out, nil
}

func poetry(path string) ([]Package, error) {
	var data struct {
		Package []map[string]any `toml:"package"`
	}
	if _, err := toml.DecodeFile(path, &data); err != nil {
		return nil, err
	}
	var out []Package
	for _, p := range data.Package {
		if truthy(p["name"]) && truthy(p["version"]) {
			out = append(out, Package{"PyPI", strings.ToLower(fmt.Sprint(p["name"])), fmt.Sprint(p["version"]), path, 0})
		}
	}
	return out, nil
}

func pipfile(path string) ([]Package, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var whole map[string]json.RawMessage
	if err := json.Unmarshal(raw, &whole); err != nil {
		return nil, err
	}
	var out []Package
	for _, section := range []string{"default", "develop"} {
		var m map[string]map[string]any
		_ = json.Unmarshal(whole[section], &m)
		for _, name := range orderedKeys(whole[section]) {
			v := fmt.Sprint(m[name]["version"])
			if m[name] != nil && strings.HasPrefix(v, "==") {
				out = append(out, Package{"PyPI", strings.ToLower(name), strings.TrimLeft(v, "="), path, 0})
			}
		}
	}
	return out, nil
}

var reqName = regexp.MustCompile(`^requirements.*\.txt$`)

func parserFor(name string) func(string) ([]Package, error) {
	switch name {
	case "package-lock.json":
		return npm
	case "composer.lock":
		return composer
	case "poetry.lock":
		return poetry
	case "Pipfile.lock":
		return pipfile
	}
	if reqName.MatchString(name) {
		return requirements
	}
	return nil
}

func lessParts(a, b string) bool {
	pa, pb := strings.Split(a, string(filepath.Separator)), strings.Split(b, string(filepath.Separator))
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return len(pa) < len(pb)
}

// FindPackages reads every lockfile under the paths (de-duplicated, first seen wins).
func FindPackages(paths []string, warn io.Writer) []Package {
	var pkgs []Package
	seen := map[Package]bool{}
	for _, root := range paths {
		st, err := os.Stat(root)
		if err != nil {
			continue
		}
		var files []string
		if !st.IsDir() {
			files = []string{root}
		} else {
			_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if d.IsDir() {
					if p != root && skipDirs[d.Name()] {
						return filepath.SkipDir
					}
					return nil
				}
				files = append(files, p)
				return nil
			})
			sort.Slice(files, func(i, j int) bool { return lessParts(files[i], files[j]) })
		}
		for _, f := range files {
			parse := parserFor(filepath.Base(f))
			if parse == nil {
				continue
			}
			got, err := parse(f)
			if err != nil {
				fmt.Fprintf(warn, "securenetes: skipped %s: %v\n", f, err)
				continue
			}
			for _, p := range got {
				if !seen[p] {
					seen[p] = true
					pkgs = append(pkgs, p)
				}
			}
		}
	}
	return pkgs
}

// ---------- advisories (OSV) ----------

var client = &http.Client{Timeout: 60 * time.Second}

func post(url string, body any, out any) error {
	raw, _ := json.Marshal(body)
	resp, err := client.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(out)
}

func get(url string, out any) error {
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out)
}

type osvVulnDoc struct {
	ID               string   `json:"id"`
	Aliases          []string `json:"aliases"`
	Summary          string   `json:"summary"`
	DatabaseSpecific struct {
		Severity any `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Package struct{ Ecosystem, Name string } `json:"package"`
		Ranges  []struct {
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

func severity(v osvVulnDoc) string {
	s := strings.ToLower(fmt.Sprint(v.DatabaseSpecific.Severity))
	switch s {
	case "moderate":
		return "medium"
	case "low", "medium", "high", "critical":
		return s
	}
	return "high"
}

func fixedVersions(v osvVulnDoc, p Package) []string {
	out := []string{}
	for _, a := range v.Affected {
		if a.Package.Ecosystem != p.Ecosystem || !strings.EqualFold(a.Package.Name, p.Name) {
			continue
		}
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if f, ok := e["fixed"]; ok {
					out = append(out, f)
				}
			}
		}
	}
	return out
}

// OSV asks osv.dev about the packages (batches of 500).
func OSV(pkgs []Package) (Hits, error) {
	hits := Hits{}
	details := map[string]osvVulnDoc{}
	for start := 0; start < len(pkgs); start += 500 {
		chunk := pkgs[start:min(start+500, len(pkgs))]
		var q []map[string]any
		for _, p := range chunk {
			q = append(q, map[string]any{"package": map[string]string{"ecosystem": p.Ecosystem, "name": p.Name}, "version": p.Version})
		}
		var res struct {
			Results []struct {
				Vulns []struct{ ID string } `json:"vulns"`
			} `json:"results"`
		}
		if err := post(osvBatch, map[string]any{"queries": q}, &res); err != nil {
			return hits, err
		}
		for i, r := range res.Results {
			if i >= len(chunk) {
				break
			}
			p := chunk[i]
			for _, v := range r.Vulns {
				d, ok := details[v.ID]
				if !ok {
					if err := get(osvVuln+v.ID, &d); err != nil {
						return hits, err
					}
					details[v.ID] = d
				}
				sum := d.Summary
				if sum == "" {
					sum = v.ID
				}
				al := d.Aliases
				if al == nil {
					al = []string{}
				}
				hits[p.Key()] = append(hits[p.Key()], Advisory{v.ID, al, sum, severity(d), fixedVersions(d, p)})
			}
		}
	}
	return hits, nil
}

// Offline returns no advisories (air-gapped runs).
func Offline([]Package) (Hits, error) { return Hits{}, nil }

// ---------- findings + heal ----------

var splitVer = regexp.MustCompile(`[.+-]`)

type vpart struct {
	kind int
	n    int64
	s    string
}

func vkey(v string) []vpart {
	var out []vpart
	for _, x := range splitVer.Split(v, -1) {
		if x == "" {
			continue
		}
		if isDigits(x) {
			n, _ := strconv.ParseInt(x, 10, 64)
			out = append(out, vpart{0, n, ""})
		} else {
			out = append(out, vpart{1, 0, x})
		}
	}
	return out
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// cmpVer compares versions like Python tuples of (kind, number, text).
func cmpVer(a, b string) int {
	ka, kb := vkey(a), vkey(b)
	for i := 0; i < len(ka) && i < len(kb); i++ {
		x, y := ka[i], kb[i]
		switch {
		case x.kind != y.kind:
			return sign(x.kind - y.kind)
		case x.n != y.n:
			if x.n < y.n {
				return -1
			}
			return 1
		case x.s != y.s:
			if x.s < y.s {
				return -1
			}
			return 1
		}
	}
	return sign(len(ka) - len(kb))
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

func label(a Advisory) string {
	for _, x := range a.Aliases {
		if strings.HasPrefix(x, "CVE-") {
			return x
		}
	}
	return a.ID
}

// Unique keeps one advisory per hole (OSV lists the same hole as GHSA, PYSEC, CVE).
func Unique(advs []Advisory) []Advisory {
	seen := map[string]bool{}
	var out []Advisory
	for _, a := range advs {
		ids := append([]string{a.ID}, a.Aliases...)
		dup := false
		for _, id := range ids {
			dup = dup || seen[id]
		}
		if dup {
			continue
		}
		for _, id := range ids {
			seen[id] = true
		}
		out = append(out, a)
	}
	return out
}

func lowestFix(fixes []string, current string) string {
	best := ""
	for _, f := range fixes {
		if cmpVer(f, current) > 0 && (best == "" || cmpVer(f, best) < 0) {
			best = f
		}
	}
	return best
}

// VersionFixingAll is the smallest upgrade that fixes every advisory that has a fix.
func VersionFixingAll(advs []Advisory, current string) string {
	best := ""
	for _, a := range advs {
		if v := lowestFix(a.Fixed, current); v != "" && (best == "" || cmpVer(v, best) > 0) {
			best = v
		}
	}
	return best
}

func sameMajor(a, b string) bool { return strings.SplitN(a, ".", 2)[0] == strings.SplitN(b, ".", 2)[0] }

// AutoFixable: only pinned requirements.txt lines, and only inside the same major version.
func AutoFixable(p Package, to string) bool {
	return p.Line > 0 && to != "" && sameMajor(p.Version, to)
}

// HowToFix gives the exact command or pin.
func HowToFix(p Package, to string) string {
	if to == "" {
		return "No fixed version yet: remove or replace the package, or isolate the code path that uses it."
	}
	warn := ""
	if !sameMajor(p.Version, to) {
		warn = " (MAJOR upgrade: run your tests in the mirror first)"
	}
	switch p.Ecosystem {
	case "npm":
		return fmt.Sprintf("npm install %s@%s%s (or bump the parent that pulls it in), then commit package-lock.json", p.Name, to, warn)
	case "Packagist":
		return fmt.Sprintf("composer require %s:^%s%s (or composer update %s), then commit composer.lock", p.Name, to, warn, p.Name)
	}
	tail := " and re-lock (poetry/pipenv lock)"
	if AutoFixable(p, to) {
		tail = " (auto-fix)"
	} else if p.Line > 0 {
		tail = ""
	}
	return fmt.Sprintf("pin %s==%s%s%s", p.Name, to, warn, tail)
}

// Scan finds vulnerable packages: one finding per package.
func Scan(paths []string, lookup Lookup, warn io.Writer) ([]rules.Finding, []Package, Hits) {
	pkgs := FindPackages(paths, warn)
	if lookup == nil {
		lookup = OSV
	}
	hits := Hits{}
	if len(pkgs) > 0 {
		h, err := lookup(pkgs)
		if err != nil {
			fmt.Fprintf(warn, "securenetes: SOLUTION: allow HTTPS to api.osv.dev (or pass --offline).\n    problem:  advisory lookup failed: %v\n", err)
		} else {
			hits = h
		}
	}
	out := []rules.Finding{}
	for _, p := range pkgs {
		advs := Unique(hits[p.Key()])
		if len(advs) == 0 {
			continue
		}
		to := VersionFixingAll(advs, p.Version)
		sev := advs[0].Severity
		for _, a := range advs[1:] {
			if rules.SeverityOrder[a.Severity] > rules.SeverityOrder[sev] {
				sev = a.Severity
			}
		}
		// the advisories attackers use come first (CISA KEV, then EPSS), then the most severe: they are the ones named
		marks := make([]exploited.Mark, len(advs))
		inWild := 0
		for i, a := range advs {
			marks[i], _ = exploited.Best(append([]string{a.ID}, a.Aliases...)...) // ok=false leaves the zero mark
			if marks[i].KEV {
				inWild++
			}
		}
		idx := make([]int, len(advs))
		for i := range idx {
			idx[i] = i
		}
		sort.SliceStable(idx, func(i, j int) bool {
			a, b := marks[idx[i]], marks[idx[j]]
			if a.Above(b) || b.Above(a) {
				return a.Above(b)
			}
			return rules.SeverityOrder[advs[idx[i]].Severity] > rules.SeverityOrder[advs[idx[j]].Severity]
		})
		worst := make([]Advisory, len(idx))
		for i, k := range idx {
			worst[i] = advs[k]
		}
		if len(worst) > 3 {
			worst = worst[:3]
		}
		var names []string
		for _, a := range worst {
			names = append(names, label(a))
		}
		plural, more := "ies", ""
		if len(advs) == 1 {
			plural = "y"
		}
		if len(advs) > 3 {
			more = ", ..."
		}
		detail := fmt.Sprintf("%d known vulnerabilit%s (%s%s): %s", len(advs), plural, strings.Join(names, ", "), more, worst[0].Summary)
		if inWild > 0 && len(advs) > 1 { // which one is named on the finding itself; here, how many of them
			detail = fmt.Sprintf("%d exploited in the wild (CISA KEV); %s", inWild, detail)
		}
		out = append(out, rules.Finding{RuleID: "DEP001", Title: "Vulnerable dependency", Severity: sev,
			Resource: fmt.Sprintf("%s:%s@%s", p.Ecosystem, p.Name, p.Version), Detail: detail,
			Fixable: AutoFixable(p, to), Solution: HowToFix(p, to), Source: p.Source})
	}
	rules.MarkExploited(out)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if rules.Before(a, b) || rules.Before(b, a) {
			return rules.Before(a, b)
		}
		return a.Resource < b.Resource
	})
	return out, pkgs, hits
}

// FixRequirements bumps pinned requirements.txt lines in place. Returns the changed files.
func FixRequirements(pkgs []Package, hits Hits) ([]string, error) {
	type bump struct{ old, new string }
	var order []string
	bumps := map[string]map[int]bump{}
	for _, p := range pkgs {
		if p.Line == 0 {
			continue
		}
		to := VersionFixingAll(Unique(hits[p.Key()]), p.Version)
		if AutoFixable(p, to) {
			if bumps[p.Source] == nil {
				bumps[p.Source] = map[int]bump{}
				order = append(order, p.Source)
			}
			bumps[p.Source][p.Line] = bump{p.Version, to}
		}
	}
	var changed []string
	for _, src := range order {
		raw, err := os.ReadFile(src)
		if err != nil {
			return changed, err
		}
		lines := strings.SplitAfter(string(raw), "\n")
		for n, b := range bumps[src] {
			re := regexp.MustCompile(`==\s*` + regexp.QuoteMeta(b.old))
			done := false
			lines[n-1] = re.ReplaceAllStringFunc(lines[n-1], func(m string) string {
				if done {
					return m
				}
				done = true
				return "==" + b.new
			})
		}
		if err := os.WriteFile(src, []byte(strings.Join(lines, "")), 0o644); err != nil {
			return changed, err
		}
		changed = append(changed, src)
	}
	return changed, nil
}
