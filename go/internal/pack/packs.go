package pack

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/mzpworkspace/securenetes/go/internal/k8s"
	"github.com/mzpworkspace/securenetes/go/internal/rules"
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

// ---------- Kubernetes (ready) ----------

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

func (kubernetes) Scan(roots []string) ([]rules.Finding, error) {
	return rules.Scan(k8s.Load(roots, os.Stderr), nil), nil
}

type fkey struct{ id, res, detail string }

func key(f rules.Finding) fkey { return fkey{f.RuleID, f.Resource, f.Detail} }

func (kubernetes) Heal(roots []string, out string) (*Heal, error) {
	docs := k8s.Load(roots, os.Stderr)
	before := rules.Scan(docs, nil)
	fixed := k8s.Clone(docs)
	for _, r := range rules.All {
		if r.Fix == nil {
			continue
		}
		for _, d := range fixed {
			if len(r.Check(d, fixed)) > 0 {
				r.Fix(d)
			}
		}
	}
	after := rules.Scan(fixed, nil)
	still := map[fkey]bool{}
	for _, f := range after {
		still[key(f)] = true
	}
	h := &Heal{}
	for _, f := range before {
		if f.Fixable && !still[key(f)] {
			h.Healed = append(h.Healed, f)
		}
	}
	h.Manual = after
	written, err := k8s.WriteBySource(fixed, filepath.Join(out, "kubernetes"))
	h.Written = written
	return h, err
}

// ---------- packs whose Go port is in progress ----------

type porting struct {
	name  string
	match func(p string, head func() string) bool
}

func (p porting) Name() string                               { return p.name }
func (p porting) Status() string                             { return Porting }
func (p porting) Match(path string, head func() string) bool { return p.match(path, head) }
func (porting) Scan([]string) ([]rules.Finding, error)       { return nil, nil }
func (porting) Heal([]string, string) (*Heal, error)         { return &Heal{}, nil }

// ---------- packs that need a collector to read the real system ----------

type collector struct {
	porting
	needs string
}

func (collector) Status() string { return Collector }

// Needs is the collector a collector pack waits for.
func Needs(p Pack) string {
	if c, ok := p.(collector); ok {
		return c.needs
	}
	return ""
}

var depFiles = map[string]bool{"package-lock.json": true, "package.json": true, "composer.lock": true,
	"requirements.txt": true, "poetry.lock": true, "Pipfile.lock": true}

func init() {
	Register(kubernetes{})
	Register(porting{"cicd", func(p string, _ func() string) bool { return isCI(p) }})
	Register(porting{"deps", func(p string, _ func() string) bool { return depFiles[filepath.Base(p)] }})
	Register(porting{"containers", func(p string, _ func() string) bool {
		b := filepath.Base(p)
		return b == "Dockerfile" || strings.HasPrefix(b, "Dockerfile.") || b == "docker-compose.yml" || b == "compose.yaml"
	}})
	Register(collector{porting{"cloud", func(p string, head func() string) bool {
		b, e := filepath.Base(p), ext(p)
		return e == ".tf" || e == ".bicep" || b == "Pulumi.yaml" || b == "cdk.json" ||
			((e == ".yaml" || e == ".yml") && !isCI(p) && strings.Contains(head(), "AWSTemplateFormatVersion"))
	}}, "Cartography import (AWS/GCP/Azure IAM, storage, network)"})
	Register(collector{porting{"hosts", func(p string, head func() string) bool {
		b, e := filepath.Base(p), ext(p)
		if b == "sshd_config" || b == "inventory" || b == "hosts.ini" || strings.HasSuffix(b, ".service") {
			return true
		}
		if (e == ".yaml" || e == ".yml") && !isCI(p) {
			h := head()
			return !strings.Contains(h, "apiVersion:") && strings.Contains(h, "hosts:") &&
				(strings.Contains(h, "tasks:") || strings.Contains(h, "roles:"))
		}
		return false
	}}, "osquery / Wazuh agent inventory"})
	Register(collector{porting{"windows-ad", func(p string, head func() string) bool {
		b, e := filepath.Base(p), ext(p)
		if (strings.HasPrefix(b, "ad_hc_") && e == ".xml") || strings.HasPrefix(b, "ADRecon") {
			return true
		}
		parts := strings.Split(b, "_")
		last := parts[len(parts)-1]
		return e == ".json" && (last == "users.json" || last == "computers.json" || last == "groups.json" ||
			last == "domains.json") && strings.Contains(head(), `"meta"`)
	}}, "PingCastle / ADRecon / BloodHound export import"})
	Register(collector{porting{"iot", func(p string, _ func() string) bool {
		b, e := filepath.Base(p), ext(p)
		return b == "mosquitto.conf" || e == ".nmap" || (strings.Contains(strings.ToLower(b), "iot") && (e == ".csv" || e == ".json"))
	}}, "network asset inventory with default-credential checks"})
}
