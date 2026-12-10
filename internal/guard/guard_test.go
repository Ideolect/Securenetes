package guard

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/cicd"
	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

// The gate the guard installs is the one in deploy/: one manifest, never two that drift apart.
func TestGateIsTheDeployManifest(t *testing.T) {
	deploy, err := os.ReadFile("../../deploy/admission-gate.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if string(deploy) != gateManifest {
		t.Fatal("internal/guard/gate.yaml differs from deploy/admission-gate.yaml: copy one onto the other")
	}
}

func TestGateRunsTheGivenImageAndPassesOurOwnRules(t *testing.T) {
	for _, img := range []string{"registry.example.com/team/securenetes:v0.1.0", "securenetes:dev", "localhost:5000/sn",
		"ghcr.io/acme/securenetes@sha256:" + strings.Repeat("a", 64)} {
		b, err := Gate(img)
		if err != nil {
			t.Fatalf("%s: %v", img, err)
		}
		if !strings.Contains(string(b), "image: "+img+"\n") || strings.Contains(string(b), "YOUR_ORG") {
			t.Fatalf("%s: image not set", img)
		}
	}
	for _, bad := range []string{"", "Securenetes:1", "x; rm -rf /", "a b", "img\nkind: Secret", "-x"} {
		if _, err := Gate(bad); err == nil {
			t.Fatalf("%q accepted as an image", bad)
		}
	}
	b, _ := Gate("registry.example.com/securenetes:v0.1.0")
	f := filepath.Join(t.TempDir(), "gate.yaml")
	if err := os.WriteFile(f, b, 0o644); err != nil {
		t.Fatal(err)
	}
	docs := k8s.Load([]string{f}, io.Discard)
	if len(docs) < 7 {
		t.Fatalf("gate manifest parsed into %d objects", len(docs))
	}
	for _, x := range rules.Scan(docs, nil) {
		if x.Severity == "high" || x.Severity == "critical" {
			t.Fatalf("the guard's own gate has a %s hole: %s %s", x.Severity, x.RuleID, x.Resource)
		}
	}
}

// The workflow the guard writes into a company's repo has no hole our own CI/CD rules know.
func TestWorkflowPassesOurOwnPipelineRules(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".github", "workflows")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"v1.2.3", "dev"} {
		f := filepath.Join(dir, "securenetes-guard.yml")
		if err := os.WriteFile(f, GitHubWorkflow(v), 0o644); err != nil {
			t.Fatal(err)
		}
		pipes := cicd.Load([]string{f}, io.Discard)
		if len(pipes) != 1 {
			t.Fatalf("workflow not read as a pipeline: %d", len(pipes))
		}
		if found := cicd.Scan(pipes); len(found) != 0 {
			t.Fatalf("the guard's own workflow has holes: %+v", found)
		}
	}
	if !strings.Contains(string(GitHubWorkflow("v1.2.3")), "securenetes@v1.2.3") ||
		!strings.Contains(string(GitHubWorkflow("dev")), "securenetes@latest") {
		t.Fatal("install version not pinned to the release")
	}
}

// The script really runs: it passes every path as one word, and fails closed when Securenetes is not installed.
func TestCheckScriptRunsAndFailsClosed(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	if _, err := CheckScript(Paths{}, "dev"); err == nil {
		t.Fatal("empty check accepted")
	}
	if _, err := CheckScript(Paths{K8s: []string{"a\nrm -rf /"}}, "dev"); err == nil {
		t.Fatal("newline path accepted")
	}
	repo := t.TempDir()
	odd := "k8s/it's here $(id)"
	b, err := CheckScript(Paths{K8s: []string{odd}, CICD: []string{"."}, Deps: []string{"web"}}, "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(repo, Script)
	if err := Write(script, b, 0o755); err != nil {
		t.Fatal(err)
	}

	// no securenetes on PATH: the change is not let through
	cmd := exec.Command(sh, script)
	cmd.Env = []string{"PATH=" + filepath.Dir(sh)}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err = cmd.Run()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 4 || !strings.HasPrefix(stderr.String(), "SOLUTION:") ||
		!strings.Contains(stderr.String(), "@v1.0.0") {
		t.Fatalf("without the binary: %v %s", err, stderr.String())
	}

	// a stand-in binary records the arguments it got and the folder it ran in, then exits like a regression
	bin := t.TempDir()
	stub := "#!/bin/sh\npwd > \"$ARGS_OUT\"\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> \"$ARGS_OUT\"; done\nexit 3\n"
	if err := os.WriteFile(filepath.Join(bin, "securenetes"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	argsOut := filepath.Join(t.TempDir(), "args")
	cmd = exec.Command(sh, script)
	cmd.Dir = t.TempDir() // the script finds the repo itself
	cmd.Env = []string{"PATH=" + bin + ":" + filepath.Dir(sh) + ":/usr/bin:/bin", "ARGS_OUT=" + argsOut}
	err = cmd.Run()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 3 {
		t.Fatalf("exit code of the check not passed through: %v", err)
	}
	got, _ := os.ReadFile(argsOut)
	lines := strings.Split(strings.TrimSpace(string(got)), "\n")
	wantDir, _ := filepath.EvalSymlinks(repo)
	gotDir, _ := filepath.EvalSymlinks(lines[0])
	want := []string{"--lock", ".securenetes-lock.json", "report", "--k8s", odd, "--cicd", ".", "--deps", "web",
		"--fail-on", "high", "-o", "securenetes-report.md"}
	if gotDir != wantDir || strings.Join(lines[1:], "|") != strings.Join(want, "|") {
		t.Fatalf("ran in %s with %q", lines[0], lines[1:])
	}
}

func TestWriteNeverOverwritesTheCompanysOwnFile(t *testing.T) {
	d := t.TempDir()
	theirs := filepath.Join(d, "ci.yml")
	if err := os.WriteFile(theirs, []byte("name: theirs\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Write(theirs, []byte("# "+Marker+"\n"), 0o644); err == nil {
		t.Fatal("overwrote a file Securenetes did not write")
	}
	if b, _ := os.ReadFile(theirs); string(b) != "name: theirs\n" {
		t.Fatal("their file changed")
	}
	ours := filepath.Join(d, "sub", "guard.sh")
	for _, body := range []string{"# " + Marker + " one\n", "# " + Marker + " two\n"} {
		if err := Write(ours, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(ours); string(b) != body {
			t.Fatalf("got %q", b)
		}
	}
	if st, _ := os.Stat(ours); st.Mode().Perm() != 0o755 || !Ours(ours) || Ours(theirs) {
		t.Fatal("mode or ownership wrong")
	}
	left, _ := filepath.Glob(filepath.Join(d, "sub", ".*"))
	if len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

// In CI the company key fetches a fresh licence first; a key that does not work stops the check (fail closed).
func TestCheckScriptPullsALicenceWithTheCompanyKey(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	repo := t.TempDir()
	b, _ := CheckScript(Paths{K8s: []string{"."}}, "dev")
	script := filepath.Join(repo, Script)
	if err := Write(script, b, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		pull, code int
		env        []string
		want       string
	}{
		{0, 0, []string{"SECURENETES_API_KEY=snk_x"}, "license pull|--lock .securenetes-lock.json"},
		{1, 4, []string{"SECURENETES_API_KEY=snk_x"}, "license pull"},
		{0, 0, []string{"SECURENETES_API_KEY=snk_x", "SECURENETES_LICENSE=SN1.x"}, "--lock .securenetes-lock.json"},
		{0, 0, nil, "--lock .securenetes-lock.json"},
	} {
		bin := t.TempDir()
		log := filepath.Join(t.TempDir(), "calls")
		stub := "#!/bin/sh\necho \"$1 $2\" >> \"$CALLS\"\n[ \"$1\" = license ] && exit " + fmt.Sprint(c.pull) + "\nexit 0\n"
		if err := os.WriteFile(filepath.Join(bin, "securenetes"), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(sh, script)
		cmd.Env = append([]string{"PATH=" + bin + ":" + filepath.Dir(sh) + ":/usr/bin:/bin", "CALLS=" + log}, c.env...)
		err := cmd.Run()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		got, _ := os.ReadFile(log)
		first := strings.Split(strings.TrimSpace(string(got)), "\n")
		if code != c.code || strings.Join(first, "|") != c.want {
			t.Fatalf("%v: exit %d, calls %q", c.env, code, first)
		}
	}
}

// Collected hosts and AWS accounts in the repo are checked on every change too.
func TestCheckScriptReadsHostsAndAWS(t *testing.T) {
	b, err := CheckScript(Paths{Hosts: []string{"infra/hosts"}, AWS: []string{"infra/aws"}}, "dev")
	if err != nil {
		t.Fatal(err)
	}
	if s := string(b); !strings.Contains(s, "--hosts 'infra/hosts'") || !strings.Contains(s, "--aws 'infra/aws'") {
		t.Fatalf("hosts or AWS left out of the check:\n%s", s)
	}
	if _, err := CheckScript(Paths{AWS: []string{"a\nb"}}, "dev"); err == nil {
		t.Fatal("a path that breaks the shell script was written")
	}
}
