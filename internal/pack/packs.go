package pack

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/mzpworkspace/securenetes/internal/aws"
	"github.com/mzpworkspace/securenetes/internal/cicd"
	"github.com/mzpworkspace/securenetes/internal/deps"
	"github.com/mzpworkspace/securenetes/internal/heal"
	"github.com/mzpworkspace/securenetes/internal/host"
	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

func readHead(path string, n int) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, n)
	m, _ := io.ReadFull(f, buf)
	return string(buf[:m])
}

func ext(p string) string { return strings.ToLower(filepath.Ext(p)) }

func isCI(p string) bool {
	switch filepath.Base(p) {
	case ".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml", "bitbucket-pipelines.yml", ".drone.yml":
		return true
	}
	s := filepath.ToSlash(p)
	return strings.Contains(s, ".github/workflows/") && (ext(p) == ".yml" || ext(p) == ".yaml")
}

// ---------- Kubernetes ----------

type kubernetes struct{}

func (kubernetes) Name() string   { return "kubernetes" }
func (kubernetes) Status() string { return Ready }
func (kubernetes) Match(p string, head func() string) bool {
	if isCI(p) {
		return false
	}
	if filepath.Base(p) == "Chart.yaml" {
		return true
	}
	if e := ext(p); e == ".yaml" || e == ".yml" {
		h := head()
		return strings.Contains(h, "apiVersion:") && strings.Contains(h, "kind:")
	}
	return false
}

func warn(o Opts) io.Writer {
	if o.Warn == nil {
		return os.Stderr
	}
	return o.Warn
}

func (kubernetes) Scan(roots []string, o Opts) ([]rules.Finding, error) {
	return rules.Scan(k8s.Load(roots, warn(o)), nil), nil
}

func sources(fs []rules.Finding) map[string]bool {
	m := map[string]bool{}
	for _, f := range fs {
		m[f.Source] = true
	}
	return m
}

func (kubernetes) Heal(roots []string, out string, o Opts) (*Heal, error) {
	docs := k8s.Load(roots, warn(o))
	fixed, rep := heal.Fix(docs)
	written, err := k8s.WriteBySource(fixed, filepath.Join(out, "kubernetes"))
	return &Heal{Healed: rep.Fixed, Manual: rep.Manual, After: rules.Scan(fixed, nil), Written: written,
		Apply: func() ([]string, error) { return heal.WriteInPlace(fixed, sources(rep.Fixed)) }}, err
}

// ---------- databases: found inside the manifests; their rules (SN038-SN041) run in the Kubernetes pack ----------

type databases struct{}

func (databases) Name() string                                 { return "databases" }
func (databases) Status() string                               { return Ready }
func (databases) Match(string, func() string) bool             { return false } // evidence comes from the manifests
func (databases) Scan([]string, Opts) ([]rules.Finding, error) { return nil, nil }
func (databases) Heal([]string, string, Opts) (*Heal, error)   { return &Heal{}, nil }

// ---------- CI/CD pipelines ----------

type pipelines struct{}

func (pipelines) Name() string                         { return "cicd" }
func (pipelines) Status() string                       { return Ready }
func (pipelines) Match(p string, _ func() string) bool { return isCI(p) }
func (pipelines) Scan(roots []string, o Opts) ([]rules.Finding, error) {
	return cicd.Scan(cicd.Load(roots, warn(o))), nil
}

func writePipe(p cicd.Pipeline, dest string) error {
	b, err := cicd.Dump(p)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dest, b, 0o644)
}

func (pipelines) Heal(roots []string, out string, o Opts) (*Heal, error) {
	fixed, closed, after := cicd.Fix(cicd.Load(roots, warn(o)))
	h := &Heal{Healed: closed, Manual: after, After: after}
	for _, p := range fixed {
		dest := filepath.Join(out, "cicd", filepath.Base(p.Path))
		if err := writePipe(p, dest); err != nil {
			return h, err
		}
		h.Written = append(h.Written, dest)
	}
	changed := sources(closed)
	h.Apply = func() ([]string, error) {
		var done []string
		for _, p := range fixed {
			if changed[p.Path] {
				if err := writePipe(p, p.Path); err != nil {
					return done, err
				}
				done = append(done, p.Path)
			}
		}
		return done, nil
	}
	return h, nil
}

// ---------- dependencies (npm, composer, pip, poetry, pipenv) ----------

type dependencies struct{}

var depFiles = map[string]bool{"package-lock.json": true, "package.json": true, "composer.lock": true,
	"requirements.txt": true, "poetry.lock": true, "Pipfile.lock": true}

func (dependencies) Name() string                         { return "deps" }
func (dependencies) Status() string                       { return Ready }
func (dependencies) Match(p string, _ func() string) bool { return depFiles[filepath.Base(p)] }

func lookup(o Opts) deps.Lookup {
	if o.Online {
		return deps.OSV
	}
	return deps.Offline
}

func (dependencies) Scan(roots []string, o Opts) ([]rules.Finding, error) {
	f, _, _ := deps.Scan(roots, lookup(o), warn(o))
	return f, nil
}

// Heal: version bumps reach the real lockfiles only through `securenetes deps --fix` (same major version);
// in `on` they are listed for a person.
func (dependencies) Heal(roots []string, _ string, o Opts) (*Heal, error) {
	f, _, _ := deps.Scan(roots, lookup(o), warn(o))
	return &Heal{Manual: f, After: f}, nil
}

// Packages counts the pinned packages (for auto).
func Packages(roots []string, o Opts) int { return len(deps.FindPackages(roots, warn(o))) }

// ---------- packs that need a collector to read the real system ----------

type base struct {
	name  string
	match func(p string, head func() string) bool
}

type collector struct {
	base
	needs string
}

func (c collector) Name() string                               { return c.name }
func (collector) Status() string                               { return Collector }
func (c collector) Match(path string, head func() string) bool { return c.match(path, head) }
func (collector) Scan([]string, Opts) ([]rules.Finding, error) { return nil, nil }
func (collector) Heal([]string, string, Opts) (*Heal, error)   { return &Heal{}, nil }

// Needs is the collector a pack waits for.
func Needs(p Pack) string {
	switch c := p.(type) {
	case collector:
		return c.needs
	case linuxHosts:
		return hostCollector
	case cloud:
		return cloudCollector
	}
	return ""
}

// StatusOf is a pack's status for what analysis found: a pack that reads collected data is ready only
// when that data is there (hosts: a snapshot), never on configuration files alone.
func StatusOf(p Pack, evidence []string) string {
	if d, ok := p.(interface{ StatusFor([]string) string }); ok {
		return d.StatusFor(evidence)
	}
	return p.Status()
}

// ---------- Linux hosts: read with `securenetes collect host`, proven in a same-OS mirror ----------

const hostCollector = "a host snapshot: run `securenetes collect host` on each Linux host (read-only; as root to see sudo and passwords)"

type linuxHosts struct{}

func (linuxHosts) Name() string   { return "hosts" }
func (linuxHosts) Status() string { return Ready }

// StatusFor: ready with a snapshot; configuration files alone only show that hosts exist.
func (linuxHosts) StatusFor(ev []string) string {
	for _, e := range ev {
		if strings.HasSuffix(e, host.Suffix) {
			return Ready
		}
	}
	return Collector
}

func (linuxHosts) Match(p string, head func() string) bool {
	b, e := filepath.Base(p), ext(p)
	if strings.HasSuffix(b, host.Suffix) || b == "sshd_config" || b == "inventory" || b == "hosts.ini" ||
		strings.HasSuffix(b, ".service") {
		return true
	}
	if (e == ".yaml" || e == ".yml") && !isCI(p) {
		h := head()
		return !strings.Contains(h, "apiVersion:") && strings.Contains(h, "hosts:") &&
			(strings.Contains(h, "tasks:") || strings.Contains(h, "roles:"))
	}
	return false
}

func hostSnapshots(roots []string) ([]*host.Snapshot, []string, error) {
	var snaps []*host.Snapshot
	files := host.Find(roots)
	for _, f := range files {
		s, err := host.Load(f)
		if err != nil {
			return nil, nil, err
		}
		snaps = append(snaps, s)
	}
	return snaps, files, nil
}

func (linuxHosts) Scan(roots []string, _ Opts) ([]rules.Finding, error) {
	snaps, files, err := hostSnapshots(roots)
	var out []rules.Finding
	for i, s := range snaps {
		out = append(out, host.Scan(s, files[i])...)
	}
	// the snapshots together are the company network: holes between its segments
	out = append(out, host.ScanNetwork(host.BuildNetwork(snaps, files))...)
	return out, err
}

// Heal writes one heal script per host. It is not applied here: a live host changes only when a person runs
// the script with --apply (after the mirror proved it), so every hole is also listed for that person.
func (linuxHosts) Heal(roots []string, out string, _ Opts) (*Heal, error) {
	snaps, files, err := hostSnapshots(roots)
	if err != nil {
		return nil, err
	}
	h := &Heal{}
	for i, s := range snaps {
		f := host.Scan(s, files[i])
		h.Manual = append(h.Manual, f...)
		h.After = append(h.After, f...)
		if len(f) == 0 {
			continue // nothing to heal on the host itself
		}
		dest := filepath.Join(out, "hosts", "heal-"+safeName(s.Hostname)+".sh")
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return h, err
		}
		if err := os.WriteFile(dest, []byte(host.Script(s)), 0o700); err != nil {
			return h, err
		}
		h.Written = append(h.Written, dest)
	}
	n := host.BuildNetwork(snaps, files)
	nf := host.ScanNetwork(n)
	h.Manual = append(h.Manual, nf...)
	h.After = append(h.After, nf...)
	for _, s := range n.Hosts {
		if len(n.FirewallPlan(s)) == 0 {
			continue
		}
		dest := filepath.Join(out, "hosts", "heal-net-"+safeName(s.Hostname)+".sh")
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return h, err
		}
		if err := os.WriteFile(dest, []byte(host.FirewallScript(n, s)), 0o700); err != nil {
			return h, err
		}
		h.Written = append(h.Written, dest)
	}
	return h, nil
}

// ---------- cloud: AWS read with `securenetes collect aws`, proven on an AWS API twin ----------

const cloudCollector = "an AWS snapshot: run `securenetes collect aws` with read-only credentials (SecurityAudit); " +
	"GCP and Azure have no collector yet"

type cloud struct{}

func (cloud) Name() string   { return "cloud" }
func (cloud) Status() string { return Ready }

// StatusFor: ready with an AWS snapshot; infrastructure code alone only shows that a cloud exists.
func (cloud) StatusFor(ev []string) string {
	for _, e := range ev {
		if strings.HasSuffix(e, aws.Suffix) {
			return Ready
		}
	}
	return Collector
}

func (cloud) Match(p string, head func() string) bool {
	b, e := filepath.Base(p), ext(p)
	return strings.HasSuffix(b, aws.Suffix) || e == ".tf" || e == ".bicep" || b == "Pulumi.yaml" || b == "cdk.json" ||
		((e == ".yaml" || e == ".yml" || e == ".json") && !isCI(p) && !strings.HasSuffix(b, aws.Suffix) &&
			strings.Contains(head(), "AWSTemplateFormatVersion"))
}

func awsSnapshots(roots []string) ([]*aws.Snapshot, []string, error) {
	var snaps []*aws.Snapshot
	files := aws.Find(roots)
	for _, f := range files {
		s, err := aws.Load(f)
		if err != nil {
			return nil, nil, err
		}
		snaps = append(snaps, s)
	}
	return snaps, files, nil
}

func (cloud) Scan(roots []string, _ Opts) ([]rules.Finding, error) {
	snaps, files, err := awsSnapshots(roots)
	var out []rules.Finding
	for i, s := range snaps {
		out = append(out, aws.Scan(s, files[i])...)
	}
	return out, err
}

// Heal writes one heal script per account. It is never applied here: the account changes only when a person
// runs it with --apply, after the twin proved it.
func (cloud) Heal(roots []string, out string, _ Opts) (*Heal, error) {
	snaps, files, err := awsSnapshots(roots)
	if err != nil {
		return nil, err
	}
	h := &Heal{}
	for i, s := range snaps {
		f := aws.Scan(s, files[i])
		h.Manual = append(h.Manual, f...)
		h.After = append(h.After, f...)
		if len(aws.Steps(s)) == 0 {
			continue
		}
		dest := filepath.Join(out, "cloud", "heal-aws-"+safeName(s.Account)+".sh")
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return h, err
		}
		if err := os.WriteFile(dest, []byte(aws.Script(s)), 0o700); err != nil {
			return h, err
		}
		h.Written = append(h.Written, dest)
	}
	return h, nil
}

func safeName(s string) string {
	b := []byte(s)
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			b[i] = '_'
		}
	}
	if len(b) == 0 {
		return "host"
	}
	return string(b)
}

func init() {
	Register(kubernetes{})
	Register(databases{})
	Register(pipelines{})
	Register(dependencies{})
	Register(collector{base{"containers", func(p string, _ func() string) bool {
		b := filepath.Base(p)
		return b == "Dockerfile" || strings.HasPrefix(b, "Dockerfile.") || b == "docker-compose.yml" || b == "compose.yaml"
	}}, "Trivy on PATH: image CVEs and baked-in keys are checked with `securenetes scan --cve`"})
	Register(cloud{})
	Register(linuxHosts{})
	Register(collector{base{"windows-ad", func(p string, head func() string) bool {
		b, e := filepath.Base(p), ext(p)
		if (strings.HasPrefix(b, "ad_hc_") && e == ".xml") || strings.HasPrefix(b, "ADRecon") {
			return true
		}
		parts := strings.Split(b, "_")
		last := parts[len(parts)-1]
		return e == ".json" && (last == "users.json" || last == "computers.json" || last == "groups.json" ||
			last == "domains.json") && strings.Contains(head(), `"meta"`)
	}}, "PingCastle / ADRecon / BloodHound export import"})
	Register(collector{base{"iot", func(p string, _ func() string) bool {
		b, e := filepath.Base(p), ext(p)
		return b == "mosquitto.conf" || e == ".nmap" || (strings.Contains(strings.ToLower(b), "iot") && (e == ".csv" || e == ".json"))
	}}, "network asset inventory with default-credential checks"})
}
