package cicd

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

const platforms = "../../examples/cicd/platforms/"

func rulesByKind(pipes []Pipeline) map[string][]string {
	got := map[string][]string{}
	for _, f := range Scan(pipes) {
		kind := strings.SplitN(f.Resource, ":", 2)[0]
		got[kind] = append(got[kind], f.RuleID)
	}
	for k := range got {
		sort.Strings(got[k])
	}
	return got
}

func TestKindOf(t *testing.T) {
	for path, want := range map[string]string{
		"repo/.github/workflows/ci.yml": "github", "repo/.gitlab-ci.yml": "gitlab", "repo/Jenkinsfile": "jenkins",
		"repo/Jenkinsfile.release": "jenkins", "repo/deploy.Jenkinsfile": "jenkins", "repo/azure-pipelines.yml": "azure",
		"repo/azure-pipelines.yaml": "azure", "repo/bitbucket-pipelines.yml": "bitbucket", "repo/.drone.yml": "drone",
		"repo/.drone.yaml": "drone", "repo/app.yaml": "", "repo/workflows/ci.yml": "", "repo/Jenkins.md": "",
	} {
		if got := KindOf(path); got != want {
			t.Errorf("KindOf(%s) = %q, want %q", path, got, want)
		}
	}
}

func TestPlatformsVulnerable(t *testing.T) {
	pipes := Load([]string{platforms + "vulnerable"}, io.Discard)
	if len(pipes) != 4 {
		t.Fatalf("want 4 pipeline files, got %d", len(pipes))
	}
	want := map[string][]string{
		"jenkins":   {"CI004", "CI006", "CI007", "CI008", "CI009", "CI010", "CI011", "CI011", "CI012"},
		"azure":     {"CI002", "CI005", "CI006", "CI007", "CI008", "CI009", "CI010", "CI013"},
		"bitbucket": {"CI005", "CI006", "CI007", "CI008", "CI009", "CI010"},
		"drone":     {"CI006", "CI007", "CI008", "CI009", "CI010", "CI012", "CI012"},
	}
	if got := rulesByKind(pipes); !reflect.DeepEqual(got, want) {
		t.Fatalf("findings by platform:\n got %v\nwant %v", got, want)
	}
}

func TestPlatformsHardenedClean(t *testing.T) {
	pipes := Load([]string{platforms + "hardened"}, io.Discard)
	if len(pipes) != 4 {
		t.Fatalf("want 4 pipeline files, got %d", len(pipes))
	}
	if f := Scan(pipes); len(f) != 0 {
		t.Fatalf("hardened pipelines must be clean, got %+v", f)
	}
}

func byKind(pipes []Pipeline, kind string) Pipeline {
	for _, p := range pipes {
		if p.Kind == kind {
			return p
		}
	}
	return Pipeline{}
}

func TestPlatformFixesCloseAndKeepTheRest(t *testing.T) {
	pipes := Load([]string{platforms + "vulnerable"}, io.Discard)
	fixed, closed, after := Fix(pipes)
	var closedIDs []string
	for _, f := range closed {
		closedIDs = append(closedIDs, f.RuleID)
	}
	sort.Strings(closedIDs)
	if !reflect.DeepEqual(closedIDs, []string{"CI002", "CI011", "CI011"}) {
		t.Fatalf("closed %v, want the Azure injection and both Groovy leaks", closedIDs)
	}
	for _, f := range after {
		if f.RuleID == "CI002" || f.RuleID == "CI011" {
			t.Fatalf("still open after the fix: %+v", f)
		}
	}

	// Jenkins: only the two references change; every other byte stays as written.
	orig, fix := byKind(pipes, "jenkins").Raw, byKind(fixed, "jenkins").Raw
	if strings.Replace(strings.Replace(fix, `\${REGISTRY_TOKEN}`, "${REGISTRY_TOKEN}", 1), `\${DEPLOY_TOKEN}`, "$DEPLOY_TOKEN", 1) != orig {
		t.Fatalf("the Jenkinsfile fix changed more than the two references:\n%s", fix)
	}

	// Azure: the macro moved to env: and the script reads the variable; the file still loads.
	b, err := Dump(byKind(fixed, "azure"))
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	if !strings.Contains(out, `"${SN_BUILD_SOURCEVERSIONMESSAGE}"`) || !strings.Contains(out, "SN_BUILD_SOURCEVERSIONMESSAGE: $(Build.SourceVersionMessage)") {
		t.Fatalf("azure fix:\n%s", out)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "azure-pipelines.yml"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	re := Load([]string{dir}, io.Discard)
	if len(re) != 1 || len(azInjection(re[0])) != 0 || len(azPipe(re[0])) != 1 {
		t.Fatalf("written Azure file must load, stay fixed and keep its other steps: %+v", re)
	}

	// Drone has no auto-fix: written back byte for byte.
	if d, _ := Dump(byKind(fixed, "drone")); string(d) != byKind(pipes, "drone").Raw {
		t.Fatal("drone file must be written back unchanged")
	}
}

func TestGroovyReading(t *testing.T) {
	src := `// sh "echo ${TOKEN}" in a comment is not a step
/* sh "${TOKEN}" */
pipeline {
  environment { TOKEN = credentials('t'); SITE = 'https://example.com//path' }
  stages { stage('x') { steps {
    sh "curl -H 'Authorization: ${TOKEN}' https://api.example.com"
    sh(script: "echo $env.TOKEN", returnStdout: true)
    sh label: 'safe', script: "echo \${TOKEN} build ${BUILD_NUMBER}"
    sh 'echo ${TOKEN}'
    bat "deploy.cmd ${TOKEN}"
    powershell """Write-Output ${TOKEN}"""
    withCredentials([usernamePassword(credentialsId: 'db', usernameVariable: 'DB_USER', passwordVariable: 'DB_PASS')]) {
      sh "psql -U ${DB_USER} -W ${DB_PASS}"
    }
  } } }
}`
	j := parseJenkins(src)
	var got []string
	for _, l := range j.leaks() {
		got = append(got, l.step.tool+":"+l.name)
	}
	want := []string{"sh:TOKEN", "sh:TOKEN", "bat:TOKEN", "powershell:TOKEN", "sh:DB_USER", "sh:DB_PASS"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("leaks %v, want %v", got, want)
	}
	p := &Pipeline{Kind: "jenkins", Raw: src}
	fixGroovyInterp(p)
	for _, s := range []string{`Authorization: \${TOKEN}'`, `echo \${TOKEN}", returnStdout`, `deploy.cmd %TOKEN%"`,
		`Write-Output \$env:TOKEN"""`, `psql -U \${DB_USER} -W \${DB_PASS}"`, `sh 'echo ${TOKEN}'`, `// sh "echo ${TOKEN}"`} {
		if !strings.Contains(p.Raw, s) {
			t.Errorf("fixed text lacks %q:\n%s", s, p.Raw)
		}
	}
	if l := parseJenkins(p.Raw).leaks(); len(l) != 0 {
		t.Fatalf("leaks after fix: %+v", l)
	}
}

type shCall struct{ Cmd, Out string }

// TestJenkinsFixRunsInGroovy runs a Jenkinsfile in real Groovy with stand-ins for the Jenkins steps and a real
// `sh -c`: before the fix the secret is in each step's command line; after it, the command line holds only
// the variable reference and the shell still prints the same output. Needs Docker (SN_DOCKER_MIRROR=1).
func TestJenkinsFixRunsInGroovy(t *testing.T) {
	if os.Getenv("SN_DOCKER_MIRROR") != "1" {
		t.Skip("set SN_DOCKER_MIRROR=1 to run the Jenkinsfile in Groovy (Docker)")
	}
	docker := strings.Fields(os.Getenv("SN_DOCKER"))
	if len(docker) == 0 {
		docker = []string{"docker"}
	}
	src, err := os.ReadFile("testdata/leak.Jenkinsfile")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	runner, _ := os.ReadFile("testdata/runner.groovy")
	p := &Pipeline{Kind: "jenkins", Path: "Jenkinsfile", Raw: string(src)}
	if n := len(jkLeaks(*p)); n != 2 {
		t.Fatalf("CI011 must see both leaks, got %d", n)
	}
	fixGroovyInterp(p)
	for name, body := range map[string]string{"runner.groovy": string(runner), "before": string(src), "after": p.Raw} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(file string) []shCall {
		args := append(docker[1:], "run", "--rm", "--network", "none", "-v", dir+":/w:ro", "groovy:4.0-jdk17",
			"groovy", "/w/runner.groovy", "/w/"+file)
		out, err := exec.Command(docker[0], args...).Output()
		if err != nil {
			t.Fatalf("groovy %s: %v", file, err)
		}
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		var calls []shCall
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &calls); err != nil || len(calls) != 2 {
			t.Fatalf("groovy %s output: %s", file, out)
		}
		return calls
	}
	before, after := run("before"), run("after")
	for i, secret := range []string{"s3cr3t-registry", "s3cr3t-deploy"} {
		if !strings.Contains(before[i].Cmd, secret) {
			t.Fatalf("the unfixed file should leak %s into the command line: %+v", secret, before[i])
		}
		if strings.Contains(after[i].Cmd, secret) {
			t.Fatalf("the fixed file still puts %s in the command line: %+v", secret, after[i])
		}
		if after[i].Out != before[i].Out {
			t.Fatalf("the fix changed what the step does: before %q after %q", before[i].Out, after[i].Out)
		}
	}
	if !strings.Contains(after[0].Cmd, "${REGISTRY_TOKEN}") || !strings.Contains(after[0].Cmd, "build 42") {
		t.Fatalf("non-secret interpolation must stay with Groovy: %+v", after[0])
	}
}
