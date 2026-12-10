// Package guard writes what keeps Securenetes on guard inside a company for as long as it has a plan: the check
// that runs on every change (one script any CI can call, and a GitHub workflow that calls it), and the admission
// gate for its cluster. `securenetes guard on` decides from the files which of them fit; this package only builds
// them, so each one is tested on its own.
package guard

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Marker is in every file the guard writes; a file without it is the company's own and is never overwritten.
const Marker = "securenetes-guard"

// Dir is Securenetes' folder in the repo (the same name the scanners skip): the check script, and in Out the
// healed copy, runtime defences and the gate manifest, which stay out of git.
const Dir = ".securenetes"

// Out is the guard's output folder inside Dir.
const Out = "out"

// Script, Workflow and Ignore are where the guard's files go, relative to the repo root.
var (
	Script   = filepath.Join(Dir, "guard.sh")
	Workflow = filepath.Join(".github", "workflows", "securenetes-guard.yml")
	Ignore   = filepath.Join(Dir, ".gitignore")
)

//go:embed gate.yaml
var gateManifest string

// Paths are the folders the check reads, relative to the repo root.
type Paths struct{ K8s, CICD, Deps, Hosts, AWS []string }

func (p Paths) empty() bool { return len(p.K8s)+len(p.CICD)+len(p.Deps)+len(p.Hosts)+len(p.AWS) == 0 }

var release = regexp.MustCompile(`^v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`)

// InstallRef is the version CI installs: this build's release tag, else the latest release (a source build has
// no tag to pin).
func InstallRef(version string) string {
	if release.MatchString(version) {
		return version
	}
	return "latest"
}

// quote makes a path one safe shell word.
func quote(s string) (string, error) {
	if s == "" || strings.ContainsAny(s, "\x00\n\r") {
		return "", fmt.Errorf("path %q cannot be written into a shell script", s)
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'", nil
}

// CheckScript is the check every change goes through: the same report the pull-request comment shows, failing on
// a new high or critical hole (exit 2) and on any locked hole that came back (exit 3). Without the binary it fails
// closed, so a missing tool never lets a change through unchecked.
func CheckScript(p Paths, version string) ([]byte, error) {
	if p.empty() {
		return nil, errors.New("nothing for the check to read: no Kubernetes, pipeline, dependency, host or cloud files")
	}
	args := []string{"securenetes", "--lock", ".securenetes-lock.json", "report"}
	for _, g := range []struct {
		flag  string
		paths []string
	}{{"--k8s", p.K8s}, {"--cicd", p.CICD}, {"--deps", p.Deps}, {"--hosts", p.Hosts}, {"--aws", p.AWS}} {
		if len(g.paths) == 0 {
			continue
		}
		args = append(args, g.flag)
		for _, x := range g.paths {
			q, err := quote(filepath.ToSlash(x))
			if err != nil {
				return nil, err
			}
			args = append(args, q)
		}
	}
	args = append(args, "--fail-on", "high", "-o", "securenetes-report.md")
	ref := InstallRef(version)
	return []byte(`#!/bin/sh
# ` + Marker + `: written by ` + "`securenetes guard on`" + `; run that again to update it, not this file.
# Every change is checked against the holes Securenetes closed: a locked hole that comes back fails (exit 3),
# a new high or critical hole fails (exit 2). Call it from any CI: sh .securenetes/guard.sh
set -eu
cd "$(dirname "$0")/.."
if ! command -v securenetes >/dev/null 2>&1; then
  echo "SOLUTION: install Securenetes (go install github.com/mzpworkspace/securenetes/cmd/securenetes@` + ref + `), then run again." >&2
  echo "    problem:  the guard cannot check this change without it, so the change is not let through." >&2
  exit 4
fi
# the company key fetches a fresh licence each run, so renewing (same key) never needs a change here
if [ -n "${SECURENETES_API_KEY:-}" ] && [ -z "${SECURENETES_LICENSE:-}" ]; then
  securenetes license pull >&2 || { echo "SOLUTION: check the SECURENETES_API_KEY secret and that the plan is paid." >&2; exit 4; }
fi
# with the company key, the same check also updates the team's dashboard (findings and graph only, never files)
if [ -n "${SECURENETES_API_KEY:-}" ]; then
  exec ` + strings.Join(args, " ") + ` --push
fi
exec ` + strings.Join(args, " ") + "\n"), nil
}

// GitHubWorkflow runs the check on every pull request and push, and comments the report on the pull request.
// Actions are pinned to commit SHAs and the token is read-only except for that one comment.
func GitHubWorkflow(version string) []byte {
	return []byte(`# ` + Marker + `: written by ` + "`securenetes guard on`" + `; run that again to update it, not this file.
# Every pull request and push is checked against the holes Securenetes closed; a hole that comes back fails.
# Add your company key (snk_...) as the repository secret SECURENETES_API_KEY: renewing keeps the same key.
name: securenetes-guard
on:
  pull_request:
  push:
permissions:
  contents: read
jobs:
  guard:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262   # v4
      - uses: actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff   # v5.6.0
        with:
          go-version: stable
          cache: false
      - name: install Securenetes
        run: go install github.com/mzpworkspace/securenetes/cmd/securenetes@` + InstallRef(version) + `
      - name: check this change
        run: sh .securenetes/guard.sh
        env:
          SECURENETES_API_KEY: ${{ secrets.SECURENETES_API_KEY }}
      - name: comment the report on the pull request
        if: always() && github.event_name == 'pull_request' && hashFiles('securenetes-report.md') != ''
        run: securenetes comment securenetes-report.md
        env:
          GITHUB_TOKEN: ${{ github.token }}
          PR_NUMBER: ${{ github.event.pull_request.number }}
`)
}

// IgnoreFile keeps the guard's output (healed copy, runtime defences, gate) out of git; the script stays in.
func IgnoreFile() []byte {
	return []byte("# " + Marker + ": the guard's output stays out of git\n" + Out + "/\n")
}

// image is a container image reference: registry/name[:tag][@sha256:digest], lower case name.
var image = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(:[0-9]+)?(/[a-z0-9]+([._-]{1,2}[a-z0-9]+)*)*` +
	`(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(@sha256:[a-f0-9]{64})?$`)

// Gate is the admission gate manifest (deploy/admission-gate.yaml) running the given image.
func Gate(img string) ([]byte, error) {
	if !image.MatchString(img) {
		return nil, fmt.Errorf("%q is not an image reference like registry.example.com/securenetes:1.0", img)
	}
	const placeholder = "image: ghcr.io/YOUR_ORG/securenetes:0.1.0   # build from the Dockerfile"
	if strings.Count(gateManifest, placeholder) != 1 {
		return nil, errors.New("the gate manifest lost its image line")
	}
	return []byte(strings.Replace(gateManifest, placeholder, "image: "+img, 1)), nil
}

// Write puts a guard file in place atomically (temp file, sync, rename). A file that is already there and does not
// carry Marker belongs to the company: it is left alone and the refusal says so.
func Write(path string, data []byte, mode os.FileMode) error {
	if old, err := os.ReadFile(path); err == nil && !strings.Contains(string(old), Marker) {
		return fmt.Errorf("%s is already there and was not written by Securenetes; left it as it is", path)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // gone after the rename; cleans up on any failure before it
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Ours reports whether a file was written by the guard.
func Ours(path string) bool {
	b, err := os.ReadFile(path)
	return err == nil && strings.Contains(string(b), Marker)
}
