// Package scanners runs open-source scanners, one after another, inside a time budget, and turns what they say into
// findings. Each scanner is one catalog entry (YAML): a pinned image, its arguments, the format it writes and the
// lowest mode that runs it. Adding a scanner is a catalog entry, not code.
//
// Three modes, each running everything the smaller one runs and then more:
//
//	normal  up to 15 minutes  fast scanners: code, keys, dependencies, images, IaC, a passive web scan
//	deep    up to 1 hour      web fuzzing and active scans
//	ultra   up to 6 hours     the widest template sets and the slowest, most thorough scans
//
// Core scanners always run; the rest form a daily pool that runs in a different order each day as far as the time
// allows, so over a few days every scanner in the catalog has run even when one day's budget cannot hold them all.
//
// Web scanners only ever reach the mirror: they run on the mirror's internal Docker network, which has no route to
// the internet or to the company's real systems. What a scanner reports is a lead until the mirror proves it.
package scanners

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Mode is how far a check goes.
type Mode int

// The modes, smallest first.
const (
	Normal Mode = iota + 1
	Deep
	Ultra
)

var modeNames = map[Mode]string{Normal: "normal", Deep: "deep", Ultra: "ultra"}

func (m Mode) String() string { return modeNames[m] }

// Cap is the most a whole check in this mode may take.
func (m Mode) Cap() time.Duration {
	switch m {
	case Normal:
		return 15 * time.Minute
	case Deep:
		return time.Hour
	case Ultra:
		return 6 * time.Hour
	}
	return 0
}

// ParseMode reads normal, deep or ultra.
func ParseMode(s string) (Mode, error) {
	for m, n := range modeNames {
		if s == n {
			return m, nil
		}
	}
	return 0, fmt.Errorf("mode %q: use normal (up to 15 minutes), deep (up to 1 hour) or ultra (up to 6 hours)", s)
}

// Target is what a scanner reads.
const (
	Repo = "repo" // the company's files, mounted read-only at /src
	Web  = "web"  // an app running in the mirror, reached at {url}
)

// Formats a scanner may write.
const (
	SARIF  = "sarif"  // SARIF 2.1.0 (most code, key, dependency and IaC scanners)
	Nuclei = "nuclei" // nuclei JSON lines
	ZAP    = "zap"    // OWASP ZAP traditional JSON report
	Wapiti = "wapiti" // Wapiti JSON report
	Nikto  = "nikto"  // Nikto JSON report
	Sqlmap = "sqlmap" // sqlmap's --results-file CSV (only injection points sqlmap confirmed)
	Nmap   = "nmap"   // Nmap XML
	// URLs is a crawler's output: one address per line, or katana JSON lines. A crawler makes no findings: what it
	// finds on the app in the mirror is added to the app's map ({targets}, {requests}) the web scanners after it read.
	URLs = "urls"
)

var formats = map[string]bool{SARIF: true, Nuclei: true, ZAP: true, Wapiti: true, Nikto: true, Sqlmap: true, Nmap: true,
	URLs: true, SwarmJSON: true, JSON: true}

// Asset is data a scanner needs that is not in its image (templates, rules), fetched once from a pinned git tag
// and mounted read-only. The scanner itself never needs the internet for it.
type Asset struct {
	Git   string `yaml:"git"`
	Ref   string `yaml:"ref"`
	Mount string `yaml:"mount"`
}

// Scanner is one catalog entry.
type Scanner struct {
	Name       string   `yaml:"name"`
	Mode       string   `yaml:"mode"`
	Target     string   `yaml:"target"`
	Image      string   `yaml:"image"`
	Args       []string `yaml:"args"`
	Output     string   `yaml:"output"`
	OutMount   string   `yaml:"out_mount"`
	Format     string   `yaml:"format"`
	Network    string   `yaml:"network"` // repo scanners: none or internet (to fetch their vulnerability database)
	Estimate   string   `yaml:"estimate"`
	Timeout    string   `yaml:"timeout"`
	Rule       string   `yaml:"rule"`
	Domain     string   `yaml:"domain"`
	Techniques []string `yaml:"techniques"`
	Solution   string   `yaml:"solution"`
	Licence    string   `yaml:"licence"`
	URL        string   `yaml:"url"`
	Asset      *Asset   `yaml:"asset"`
	// Fields is where a json report keeps each part of a finding (format json only): a tool plugs in with no code.
	Fields *FieldMap `yaml:"fields"`
	// DB is the scanner's own vulnerability database: fetched once and kept between checks, each run reading a
	// private copy ({db}), instead of every run downloading it again.
	DB *DB `yaml:"db"`
	// Rotate puts the scanner in the daily pool: core scanners always run first, then the pool in an order that
	// changes every day, as far as the mode's time allows. A tool left out today leads the line on another day.
	Rotate bool `yaml:"rotate"`
	// Files names what a repo scanner reads (file name patterns, e.g. "*.go", or paths from the top of the files,
	// e.g. ".github/workflows/*.yml"); with none of them in the folder it is skipped as "nothing of its kind here"
	// instead of failing on an empty input.
	Files []string `yaml:"files"`
	// Build is an image built from one pinned commit, for a tool that publishes none (then image is left out).
	Build *Build `yaml:"build"`
	// Model makes the scanner an AI agent: the ways it can reach a model, the first this machine has a key for.
	// Its hands stay in the mirror; its only way out is to that model, through Securenetes's egress proxy.
	Model []ModelOption `yaml:"model"`

	mode     Mode
	estimate time.Duration
	timeout  time.Duration
}

// Crawler reports whether the scanner maps the app for the scanners after it instead of finding holes.
func (s *Scanner) Crawler() bool { return s.Format == URLs }

// ReadsMap reports whether the scanner attacks the app's map ({targets} or {requests}), so a later round that
// mapped more of the app runs it again on what is new.
func (s *Scanner) ReadsMap() bool {
	for _, a := range s.Args {
		if strings.Contains(a, "{targets}") || strings.Contains(a, "{requests}") {
			return true
		}
	}
	return false
}

// RunsIn reports whether a check in mode m runs this scanner.
func (s *Scanner) RunsIn(m Mode) bool { return s.mode <= m }

// EstimateDur is how long one run usually takes.
func (s *Scanner) EstimateDur() time.Duration { return s.estimate }

// Limit is the longest one run may take.
func (s *Scanner) Limit() time.Duration { return s.timeout }

// MinMode is the smallest mode that runs this scanner.
func (s *Scanner) MinMode() Mode { return s.mode }

var (
	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,39}$`)
	imageRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9./_-]*:[A-Za-z0-9._-]+@sha256:[a-f0-9]{64}$`)
	ruleRe   = regexp.MustCompile(`^SCN[0-9]{3}$`)
	techRe   = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
	refRe    = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,100}$`)
	holderRe = regexp.MustCompile(`\{[a-z]+\}`)
)

// Domains a scanner's findings may fall under on the dashboard.
var Domains = map[string]bool{"code": true, "deps": true, "web": true, "kubernetes": true, "cicd": true}

var holders = map[string]map[string]bool{
	Repo: {"{src}": true, "{out}": true, "{assets}": true, "{db}": true},
	Web: {"{url}": true, "{host}": true, "{out}": true, "{assets}": true, "{targets}": true, "{requests}": true,
		"{seeds}": true, "{model}": true},
}

// check refuses an entry that could run unpinned code, write outside its folder, outlive its mode or leave a
// finding without a technique.
func (s *Scanner) check() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("scanner %q: "+format, append([]any{s.Name}, a...)...)
	}
	if !nameRe.MatchString(s.Name) {
		return fmt.Errorf("scanner name %q: lowercase letters, digits and -", s.Name)
	}
	var err error
	if s.mode, err = ParseMode(s.Mode); err != nil {
		return bad("%v", err)
	}
	if s.Target != Repo && s.Target != Web {
		return bad("target must be repo or web")
	}
	if s.Build == nil && !imageRe.MatchString(s.Image) {
		return bad("image must be pinned as name:tag@sha256:<digest> (or built from a pinned commit)")
	}
	if err := s.checkAgent(); err != nil {
		return err
	}
	if !formats[s.Format] {
		return bad("format %q is not one Securenetes reads", s.Format)
	}
	switch {
	case s.Format == JSON && s.Fields == nil:
		return bad("a json report needs fields: where it keeps each part of a finding")
	case s.Format != JSON && s.Fields != nil:
		return bad("fields are only for the json format")
	case s.Fields != nil:
		if err := s.Fields.check(s.Target); err != nil {
			return bad("%v", err)
		}
	}
	if s.Output != "-" && (s.Output == "" || strings.Contains(s.Output, "..") || strings.HasPrefix(s.Output, "/") ||
		strings.Contains(s.Output, "\\")) {
		return bad("output must be a path inside the output folder (a * may stand for one folder), or - for what the scanner prints")
	}
	if s.OutMount == "" {
		s.OutMount = "/out"
	}
	if !strings.HasPrefix(s.OutMount, "/") || strings.Contains(s.OutMount, "..") {
		return bad("out_mount must be an absolute path")
	}
	switch {
	case s.Target == Web && s.Network != "":
		return bad("web scanners always run on the mirror network; leave network out")
	case s.Target == Repo && s.Network != "none" && s.Network != "internet":
		return bad("network must be none or internet")
	}
	if len(s.Args) == 0 {
		return bad("args are empty")
	}
	for _, a := range s.Args {
		for _, h := range holderRe.FindAllString(a, -1) {
			if !holders[s.Target][h] {
				return bad("%s is not a placeholder a %s scanner gets", h, s.Target)
			}
		}
		if strings.Contains(a, "{assets}") && s.Asset == nil {
			return bad("{assets} is used but the entry has no asset")
		}
		if strings.Contains(a, "{db}") && s.DB == nil {
			return bad("{db} is used but the entry has no db")
		}
		if (strings.Contains(a, "{targets}") || strings.Contains(a, "{requests}")) && s.Crawler() {
			return bad("a crawler writes the app's map ({targets}, {requests}); it cannot read it")
		}
		if strings.Contains(a, "{seeds}") && !s.Crawler() {
			return bad("{seeds} (where a crawler starts) is only for crawlers")
		}
	}
	if s.DB != nil {
		if err := s.DB.check(s); err != nil {
			return err
		}
	}
	if s.estimate, err = time.ParseDuration(s.Estimate); err != nil || s.estimate <= 0 {
		return bad("estimate must be a duration such as 2m")
	}
	if s.timeout, err = time.ParseDuration(s.Timeout); err != nil || s.timeout < s.estimate {
		return bad("timeout must be a duration at least as long as the estimate")
	}
	if s.timeout > s.mode.Cap() {
		return bad("timeout %s is longer than the %s mode allows (%s)", s.timeout, s.mode, s.mode.Cap())
	}
	if s.Crawler() {
		if s.Target != Web {
			return bad("a crawler maps an app in the mirror: its target is web")
		}
		if s.Rule != "" || s.Domain != "" || len(s.Techniques) > 0 || s.Solution != "" || len(s.Files) > 0 {
			return bad("a crawler makes no findings: leave rule, domain, techniques, solution and files out")
		}
		if s.Licence == "" || !strings.HasPrefix(s.URL, "https://") {
			return bad("licence and an https url are required")
		}
		return s.checkAsset()
	}
	if !ruleRe.MatchString(s.Rule) {
		return bad("rule must be SCN and three digits")
	}
	if !Domains[s.Domain] {
		return bad("domain %q is not one the dashboard shows", s.Domain)
	}
	if len(s.Techniques) == 0 {
		return bad("name at least one ATT&CK technique its findings open")
	}
	for _, t := range s.Techniques {
		if !techRe.MatchString(t) {
			return bad("%q is not an ATT&CK technique id", t)
		}
	}
	if strings.TrimSpace(s.Solution) == "" || s.Licence == "" || !strings.HasPrefix(s.URL, "https://") {
		return bad("solution, licence and an https url are required")
	}
	for _, f := range s.Files {
		if _, err := filepath.Match(f, "x"); err != nil || strings.HasPrefix(f, "/") || strings.Contains(f, "..") ||
			strings.Contains(f, "\\") || s.Target != Repo {
			return bad("files are file name patterns, or paths from the top of the files (.github/workflows/*.yml), and only for repo scanners")
		}
	}
	return s.checkAsset()
}

func (s *Scanner) checkAsset() error {
	if a := s.Asset; a != nil {
		if !strings.HasPrefix(a.Git, "https://") || !refRe.MatchString(a.Ref) || strings.HasPrefix(a.Ref, "-") ||
			!strings.HasPrefix(a.Mount, "/") || strings.Contains(a.Mount, "..") {
			return fmt.Errorf("scanner %q: asset needs an https git url, a tag and an absolute mount", s.Name)
		}
	}
	return nil
}

//go:embed catalog/*.yaml
var builtin embed.FS

// Catalog is every scanner, in run order: by mode, then as written.
type Catalog struct {
	Scanners []*Scanner
	byRule   map[string]*Scanner
}

// Load reads the built-in catalog and every *.yaml in the folders of $SECURENETES_SCANNERS. A bad entry refuses the
// whole catalog: a check never runs with a scanner that was quietly dropped.
func Load() (*Catalog, error) {
	var all []*Scanner
	read := func(name string, b []byte) error {
		var doc struct {
			Scanners []*Scanner `yaml:"scanners"`
		}
		if err := yaml.Unmarshal(b, &doc); err != nil {
			return fmt.Errorf("%s: %v", name, err)
		}
		all = append(all, doc.Scanners...)
		return nil
	}
	files, _ := fs.Glob(builtin, "catalog/*.yaml")
	sort.Strings(files)
	for _, f := range files {
		b, _ := builtin.ReadFile(f)
		if err := read(f, b); err != nil {
			return nil, err
		}
	}
	for _, dir := range filepath.SplitList(os.Getenv("SECURENETES_SCANNERS")) {
		if dir == "" {
			continue
		}
		extra, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
		if err != nil {
			return nil, err
		}
		sort.Strings(extra)
		for _, f := range extra {
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			if err := read(f, b); err != nil {
				return nil, err
			}
		}
	}
	return build(all)
}

func build(all []*Scanner) (*Catalog, error) {
	c := &Catalog{byRule: map[string]*Scanner{}}
	names := map[string]bool{}
	for _, s := range all {
		if s == nil {
			return nil, errors.New("an empty scanner entry")
		}
		if err := s.check(); err != nil {
			return nil, err
		}
		if names[s.Name] {
			return nil, fmt.Errorf("scanner %q is listed twice", s.Name)
		}
		if s.Crawler() {
			names[s.Name] = true
			c.Scanners = append(c.Scanners, s)
			continue
		}
		if o := c.byRule[s.Rule]; o != nil && o.Domain != s.Domain {
			return nil, fmt.Errorf("scanners %q and %q share rule %s but not its domain", o.Name, s.Name, s.Rule)
		}
		names[s.Name] = true
		c.byRule[s.Rule] = s
		c.Scanners = append(c.Scanners, s)
	}
	sort.SliceStable(c.Scanners, func(i, j int) bool { return c.Scanners[i].mode < c.Scanners[j].mode })
	return c, nil
}

// For lists the scanners a check in mode m runs, in order.
func (c *Catalog) For(m Mode) []*Scanner {
	var out []*Scanner
	for _, s := range c.Scanners {
		if s.RunsIn(m) {
			out = append(out, s)
		}
	}
	return out
}

var memo struct {
	sync.Mutex
	env string
	c   *Catalog
}

// byRule finds the scanner that owns a rule, reading the catalog once per $SECURENETES_SCANNERS value.
func byRule(rule string) *Scanner {
	if !ruleRe.MatchString(rule) {
		return nil
	}
	memo.Lock()
	defer memo.Unlock()
	env := os.Getenv("SECURENETES_SCANNERS")
	if memo.c == nil || memo.env != env {
		c, err := Load()
		if err != nil {
			return nil
		}
		memo.c, memo.env = c, env
	}
	return memo.c.byRule[rule]
}

// DomainOf names the dashboard area of a scanner rule ("" when the rule is not a scanner's).
func DomainOf(rule string) string {
	if s := byRule(rule); s != nil {
		return s.Domain
	}
	return ""
}

// TechniquesOf lists the ATT&CK techniques a scanner rule's findings open.
func TechniquesOf(rule string) []string {
	if s := byRule(rule); s != nil {
		return append([]string(nil), s.Techniques...)
	}
	return nil
}
