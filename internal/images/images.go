// Package images looks up image CVEs and baked-in credentials for SN019 / SN037 (OWASP K02).
// Off by default so scans stay fast and offline; `--cve` turns on the Trivy backend.
package images

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"sync"
	"time"
)

// Vuln is one CVE or one leaked credential (its value is never stored).
type Vuln struct {
	Type     string // vuln | secret
	ID       string
	Severity string
	Pkg      string
	Fixed    string
}

// Scanner returns findings for one image.
type Scanner func(image string) []Vuln

var (
	mu      sync.Mutex
	current Scanner
	cache   = map[string][]Vuln{}
)

// Use sets the scanner (nil = off).
func Use(s Scanner) {
	mu.Lock()
	defer mu.Unlock()
	current, cache = s, map[string][]Vuln{}
}

// On reports whether a scanner is set.
func On() bool {
	mu.Lock()
	defer mu.Unlock()
	return current != nil
}

// Scan returns (cached) results for an image.
func Scan(image string) []Vuln {
	mu.Lock()
	s := current
	if v, ok := cache[image]; ok || s == nil {
		mu.Unlock()
		return v
	}
	mu.Unlock()
	v := s(image)
	mu.Lock()
	cache[image] = v
	mu.Unlock()
	return v
}

// TrivyAvailable reports whether the trivy binary is installed.
func TrivyAvailable() bool { _, err := exec.LookPath("trivy"); return err == nil }

// Trivy scans an image (argv, no shell: the image name comes from untrusted manifests).
func Trivy(image string) []Vuln {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "trivy", "image", "--quiet", "--format", "json", "--scanners", "vuln,secret",
		"--severity", "HIGH,CRITICAL", "--", image).Output()
	if err != nil {
		fmt.Fprintf(os.Stderr, "securenetes: could not scan image %s: %v\n", image, err)
		return nil
	}
	var res struct {
		Results []struct {
			Target          string
			Vulnerabilities []struct{ VulnerabilityID, Severity, PkgName, FixedVersion string }
			Secrets         []struct{ RuleID, Severity string }
		}
	}
	if json.Unmarshal(out, &res) != nil {
		return nil
	}
	var v []Vuln
	for _, r := range res.Results {
		for _, x := range r.Vulnerabilities {
			v = append(v, Vuln{"vuln", x.VulnerabilityID, x.Severity, x.PkgName, x.FixedVersion})
		}
		for _, s := range r.Secrets {
			v = append(v, Vuln{"secret", s.RuleID, s.Severity, r.Target, ""})
		}
	}
	rank := func(s string) int {
		switch s {
		case "CRITICAL":
			return 0
		case "HIGH":
			return 1
		}
		return 9
	}
	sort.SliceStable(v, func(i, j int) bool { return rank(v[i].Severity) < rank(v[j].Severity) })
	return v
}
