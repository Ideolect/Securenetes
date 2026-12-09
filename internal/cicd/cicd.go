// Package cicd is the CI/CD pack: pipeline holes mapped to the OWASP Top 10 CI/CD Security Risks.
// Reads GitHub Actions workflows (.github/workflows/*.yml), GitLab CI (.gitlab-ci.yml), Jenkins (Jenkinsfile),
// Azure Pipelines (azure-pipelines.yml), Bitbucket Pipelines (bitbucket-pipelines.yml) and Drone (.drone.yml);
// deterministic checks, solution first, auto-fix where it is safe, re-scan to verify.
package cicd

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

// Risks of the OWASP Top 10 CI/CD, in order.
var Risks = []string{"CICD-SEC-1", "CICD-SEC-2", "CICD-SEC-3", "CICD-SEC-4", "CICD-SEC-5", "CICD-SEC-6",
	"CICD-SEC-7", "CICD-SEC-8", "CICD-SEC-9", "CICD-SEC-10"}

var Titles = map[string]string{
	"CICD-SEC-1": "Insufficient Flow Control Mechanisms", "CICD-SEC-2": "Inadequate Identity and Access Management",
	"CICD-SEC-3": "Dependency Chain Abuse", "CICD-SEC-4": "Poisoned Pipeline Execution (PPE)",
	"CICD-SEC-5": "Insufficient PBAC (Pipeline-Based Access Controls)", "CICD-SEC-6": "Insufficient Credential Hygiene",
	"CICD-SEC-7": "Insecure System Configuration", "CICD-SEC-8": "Ungoverned Usage of 3rd Party Services",
	"CICD-SEC-9": "Improper Artifact Integrity Validation", "CICD-SEC-10": "Insufficient Logging and Visibility",
}

// Gaps: risks that live in platform settings, not in pipeline files.
var Gaps = map[string]string{"CICD-SEC-10": "audit log streaming is a platform setting; checked by the GitHub/GitLab app adapter"}

// Pipeline is one pipeline file.
type Pipeline struct {
	Kind string // github | gitlab | jenkins | azure | bitbucket | drone
	Path string
	Doc  map[string]any   // YAML pipelines (github, gitlab, azure, bitbucket)
	Docs []map[string]any // drone: every pipeline document in the file
	Raw  string           // jenkins and drone: the file text, written back as text
}

// KindOf names the CI system a file belongs to, or "" when it is not a pipeline file.
func KindOf(path string) string {
	b := filepath.Base(path)
	ext := strings.ToLower(filepath.Ext(b))
	dir := filepath.Dir(path)
	switch {
	case (ext == ".yml" || ext == ".yaml") && filepath.Base(dir) == "workflows" && filepath.Base(filepath.Dir(dir)) == ".github":
		return "github"
	case b == ".gitlab-ci.yml":
		return "gitlab"
	case b == "Jenkinsfile" || strings.HasPrefix(b, "Jenkinsfile.") || strings.HasSuffix(b, ".Jenkinsfile"):
		return "jenkins"
	case b == "azure-pipelines.yml" || b == "azure-pipelines.yaml":
		return "azure"
	case b == "bitbucket-pipelines.yml":
		return "bitbucket"
	case b == ".drone.yml" || b == ".drone.yaml":
		return "drone"
	}
	return ""
}

// ---------- loading ----------

func load(raw []byte) (map[string]any, error) {
	docs, err := k8s.DecodeAll(raw)
	if err != nil || len(docs) == 0 {
		return nil, err
	}
	doc := k8s.Map(docs[0])
	if doc == nil {
		return nil, nil
	}
	if v, ok := doc["True"]; ok { // YAML 1.1 reads the key `on:` as True
		keys := k8s.Keys(doc)
		delete(doc, "True")
		doc["on"] = v
		for i, k := range keys {
			if k == "True" {
				keys[i] = "on"
			}
		}
		k8s.SetKeys(doc, keys)
	}
	return doc, nil
}

func isGitlab(name string) bool { return strings.HasSuffix(name, ".gitlab-ci.yml") }

// Load finds every pipeline file under the paths.
func Load(paths []string, warn io.Writer) []Pipeline {
	type f struct{ kind, path string }
	var files []f
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		if !st.IsDir() {
			kind := KindOf(p)
			if kind == "" {
				kind = "github"
				if isGitlab(filepath.Base(p)) {
					kind = "gitlab"
				}
			}
			files = append(files, f{kind, p})
			continue
		}
		var all []string
		_ = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() && path != p && d.Name() == k8s.StateDir {
				return filepath.SkipDir
			}
			if err == nil {
				all = append(all, path)
			}
			return nil
		})
		sort.Slice(all, func(i, j int) bool { return lessParts(all[i], all[j]) })
		for _, wf := range all {
			if kind := KindOf(wf); kind != "" {
				if st, err := os.Stat(wf); err == nil && !st.IsDir() {
					files = append(files, f{kind, wf})
				}
			}
		}
	}
	var out []Pipeline
	for _, x := range files {
		raw, err := os.ReadFile(x.path)
		if err != nil {
			continue
		}
		switch x.kind {
		case "jenkins":
			out = append(out, Pipeline{Kind: x.kind, Path: x.path, Raw: string(raw)})
			continue
		case "drone":
			docs, err := k8s.DecodeAll(raw)
			if err != nil {
				fmt.Fprintf(warn, "securenetes: skipped %s: not valid YAML\n", x.path)
				continue
			}
			var pipes []map[string]any
			for _, d := range docs {
				if m := k8s.Map(d); m != nil && str(m["kind"]) == "pipeline" {
					pipes = append(pipes, m)
				}
			}
			if len(pipes) > 0 {
				out = append(out, Pipeline{Kind: x.kind, Path: x.path, Docs: pipes, Raw: string(raw)})
			}
			continue
		}
		doc, err := load(raw)
		if err != nil {
			fmt.Fprintf(warn, "securenetes: skipped %s: not valid YAML\n", x.path)
			continue
		}
		if doc != nil {
			out = append(out, Pipeline{Kind: x.kind, Path: x.path, Doc: doc})
		}
	}
	return out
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

// ---------- helpers ----------

func triggers(doc map[string]any) map[string]bool {
	out := map[string]bool{}
	switch on := doc["on"].(type) {
	case string:
		out[on] = true
	case []any:
		for _, x := range on {
			out[k8s.PyStr(x)] = true
		}
	case map[string]any:
		for k := range on {
			out[k] = true
		}
	}
	return out
}

type named struct {
	name string
	job  map[string]any
}

func jobs(doc map[string]any) []named {
	m := k8s.Map(doc["jobs"])
	var out []named
	for _, k := range k8s.Keys(m) {
		if j := k8s.Map(m[k]); j != nil {
			out = append(out, named{k, j})
		} else {
			out = append(out, named{k, map[string]any{}})
		}
	}
	return out
}

func steps(job map[string]any) []map[string]any {
	var out []map[string]any
	for _, s := range k8s.List(job["steps"]) {
		if m := k8s.Map(s); m != nil {
			out = append(out, m)
		}
	}
	return out
}

var reserved = map[string]bool{"stages": true, "variables": true, "include": true, "default": true, "workflow": true,
	"image": true, "services": true, "cache": true, "before_script": true, "after_script": true}

func gitlabJobs(doc map[string]any) []named {
	var out []named
	for _, k := range k8s.Keys(doc) {
		if j := k8s.Map(doc[k]); j != nil && !reserved[k] && !strings.HasPrefix(k, ".") {
			out = append(out, named{k, j})
		}
	}
	return out
}

func scripts(job map[string]any) []string {
	var out []string
	for _, k := range []string{"before_script", "script", "after_script"} {
		switch v := job[k].(type) {
		case []any:
			for _, x := range v {
				out = append(out, k8s.PyStr(x))
			}
		default:
			if k8s.Truthy(v) {
				out = append(out, k8s.PyStr(v))
			}
		}
	}
	return out
}

var (
	untrusted = regexp.MustCompile(`\$\{\{\s*(github\.event\.(issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|` +
		`review\.body|review_comment\.body|pages\.[^}]*page_name|commits[^}]*message|head_commit\.message|` +
		`head_commit\.author\.(email|name)|pull_request\.head\.ref|pull_request\.head\.label|` +
		`workflow_run\.head_branch)|github\.head_ref)\s*\}\}`)
	prHead      = regexp.MustCompile(`github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|refs/pull/`)
	sha         = regexp.MustCompile(`@[0-9a-f]{40}$`)
	credName    = regexp.MustCompile(`(?i)(PASS(WORD)?|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)`)
	longLived   = regexp.MustCompile(`secrets\.(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|GCP_SA_KEY|GOOGLE_CREDENTIALS|AZURE_CREDENTIALS|AZURE_CLIENT_SECRET)\b`)
	pipeToShell = regexp.MustCompile(`(curl|wget)[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b`)
	deployRe    = regexp.MustCompile(`\b(kubectl\s+(apply|set|rollout)|helm\s+(upgrade|install)|terraform\s+apply|aws\s+ecs\s+update-service|gcloud\s+run\s+deploy)\b`)
	imagePush   = regexp.MustCompile(`\bdocker\s+push\b|docker/build-push-action|\bpush:\s*true\b`)
	signing     = regexp.MustCompile(`\bcosign\b|attest-build-provenance|slsa-github-generator|\bnotation\s+sign\b`)
	nonAlnum    = regexp.MustCompile(`[^A-Za-z0-9]+`)
)

func text(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := k8s.MarshalValue(v)
	return string(b)
}

func str(v any) string {
	if v == nil {
		return ""
	}
	return k8s.PyStr(v)
}

// ---------- rules ----------

func ci001(p Pipeline) []string {
	t := triggers(p.Doc)
	if p.Kind != "github" || !(t["pull_request_target"] || t["workflow_run"]) {
		return nil
	}
	var hits []string
	for _, j := range jobs(p.Doc) {
		for _, s := range steps(j.job) {
			w := s["with"]
			if w == nil {
				w = map[string]any{}
			}
			if strings.HasPrefix(str(s["uses"]), "actions/checkout") && prHead.MatchString(text(w)) {
				hits = append(hits, fmt.Sprintf("job '%s' checks out untrusted PR code in a privileged pull_request_target/"+
					"workflow_run context (token and secrets exposed to the PR author)", j.name))
			}
		}
	}
	return hits
}

func ci002(p Pipeline) []string {
	if p.Kind != "github" {
		return nil
	}
	var hits []string
	for _, j := range jobs(p.Doc) {
		for i, s := range steps(j.job) {
			for _, m := range untrusted.FindAllStringSubmatch(str(s["run"]), -1) {
				hits = append(hits, fmt.Sprintf("job '%s' step %d puts attacker-controlled %s straight into a shell", j.name, i+1, m[1]))
			}
			for _, m := range untrusted.FindAllStringSubmatch(str(k8s.Map(s["with"])["script"]), -1) {
				hits = append(hits, fmt.Sprintf("job '%s' step %d puts attacker-controlled %s into github-script code", j.name, i+1, m[1]))
			}
		}
	}
	return hits
}

func ci003(p Pipeline) []string {
	if p.Kind != "github" {
		return nil
	}
	top, hasTop := p.Doc["permissions"]
	if top == "write-all" {
		return []string{"workflow grants permissions: write-all to GITHUB_TOKEN"}
	}
	var hits []string
	for _, j := range jobs(p.Doc) {
		if j.job["permissions"] == "write-all" {
			hits = append(hits, fmt.Sprintf("job '%s' grants permissions: write-all", j.name))
		}
	}
	if !hasTop || top == nil {
		var missing []string
		for _, j := range jobs(p.Doc) {
			if _, ok := j.job["permissions"]; !ok {
				missing = append(missing, j.name)
			}
		}
		if len(missing) > 0 {
			hits = append(hits, fmt.Sprintf("no permissions block for job(s) %s: GITHUB_TOKEN gets the repo default, "+
				"often read/write", strings.Join(missing, ", ")))
		}
	}
	return hits
}

func ci004(p Pipeline) []string {
	if p.Kind != "github" {
		return nil
	}
	var hits []string
	for _, j := range jobs(p.Doc) {
		refs := []any{j.job["uses"]}
		for _, s := range steps(j.job) {
			refs = append(refs, s["uses"])
		}
		for _, r := range refs {
			if !k8s.Truthy(r) {
				continue
			}
			u := k8s.PyStr(r)
			if strings.HasPrefix(u, "./") || strings.HasPrefix(u, "docker://") {
				continue
			}
			owner := strings.SplitN(u, "/", 2)[0]
			if !sha.MatchString(u) {
				trust := "third-party"
				if owner == "actions" || owner == "github" {
					trust = "GitHub-owned"
				}
				hits = append(hits, fmt.Sprintf("job '%s' uses %s action %s by a movable tag, not a commit SHA", j.name, trust, u))
			}
		}
	}
	return hits
}

func ci005(p Pipeline) []string {
	t := triggers(p.Doc)
	if p.Kind != "github" || !(t["pull_request"] || t["pull_request_target"]) {
		return nil
	}
	var hits []string
	for _, j := range jobs(p.Doc) {
		labels := k8s.List(j.job["runs-on"])
		if labels == nil {
			labels = []any{j.job["runs-on"]}
		}
		for _, l := range labels {
			if k8s.PyStr(l) == "self-hosted" {
				hits = append(hits, fmt.Sprintf("job '%s' runs pull-request code on a self-hosted runner (persistent machine, "+
					"internal network)", j.name))
				break
			}
		}
	}
	return hits
}

func ci006(p Pipeline) []string {
	set := map[string]bool{}
	for _, m := range longLived.FindAllStringSubmatch(text(p.Doc), -1) {
		set[m[1]] = true
	}
	if len(set) == 0 {
		return nil
	}
	var found []string
	for k := range set {
		found = append(found, k)
	}
	sort.Strings(found)
	return []string{fmt.Sprintf("pipeline uses long-lived cloud keys (%s) instead of short-lived OIDC federation",
		strings.Join(found, ", "))}
}

func ci007(p Pipeline) []string {
	var hits []string
	scanEnv := func(env any, where string) {
		m := k8s.Map(env)
		for _, k := range k8s.Keys(m) {
			sv := str(m[k])
			if credName.MatchString(k) && sv != "" && !strings.Contains(sv, "${{") && !strings.HasPrefix(sv, "$") {
				hits = append(hits, fmt.Sprintf("%s sets %s to a literal value in the pipeline file", where, k))
			}
		}
	}
	if p.Kind == "github" {
		scanEnv(p.Doc["env"], "workflow env")
		for _, j := range jobs(p.Doc) {
			scanEnv(j.job["env"], fmt.Sprintf("job '%s' env", j.name))
			for _, s := range steps(j.job) {
				scanEnv(s["env"], fmt.Sprintf("job '%s' step env", j.name))
			}
		}
	} else {
		scanEnv(p.Doc["variables"], "global variables")
		for _, j := range gitlabJobs(p.Doc) {
			scanEnv(j.job["variables"], fmt.Sprintf("job '%s' variables", j.name))
		}
	}
	return hits
}

func ci008(p Pipeline) []string {
	var hits []string
	if p.Kind == "github" {
		for _, j := range jobs(p.Doc) {
			var parts []string
			for _, s := range steps(j.job) {
				parts = append(parts, str(s["run"]))
			}
			if deployRe.MatchString(strings.Join(parts, " ")) && !k8s.Truthy(j.job["environment"]) {
				hits = append(hits, fmt.Sprintf("job '%s' deploys without an `environment:` (no required reviewers or branch rules)", j.name))
			}
		}
	} else {
		for _, j := range gitlabJobs(p.Doc) {
			if deployRe.MatchString(strings.Join(scripts(j.job), " ")) && !k8s.Truthy(j.job["environment"]) {
				hits = append(hits, fmt.Sprintf("job '%s' deploys without an `environment:` (no protected environment or approval)", j.name))
			}
		}
	}
	return hits
}

func ci009(p Pipeline) []string {
	var hits []string
	if p.Kind == "github" {
		for _, j := range jobs(p.Doc) {
			for _, s := range steps(j.job) {
				if pipeToShell.MatchString(str(s["run"])) {
					hits = append(hits, fmt.Sprintf("job '%s' pipes a downloaded script straight into a shell", j.name))
				}
			}
		}
	} else {
		for _, j := range gitlabJobs(p.Doc) {
			if pipeToShell.MatchString(strings.Join(scripts(j.job), " ")) {
				hits = append(hits, fmt.Sprintf("job '%s' pipes a downloaded script straight into a shell", j.name))
			}
		}
	}
	return hits
}

func ci010(p Pipeline) []string {
	t := text(p.Doc)
	if imagePush.MatchString(t) && !signing.MatchString(t) {
		return []string{"pipeline publishes images without signing or provenance (cosign / build attestation)"}
	}
	return nil
}

// ---------- fixes (only the safe ones) ----------

func fixPermissions(p *Pipeline) {
	if p.Kind != "github" {
		return
	}
	if v, ok := p.Doc["permissions"]; !ok || v == nil || v == "write-all" {
		if !ok {
			k8s.SetKeys(p.Doc, append(k8s.Keys(p.Doc), "permissions"))
		}
		p.Doc["permissions"] = map[string]any{"contents": "read"}
	}
	for _, j := range jobs(p.Doc) {
		if j.job["permissions"] == "write-all" {
			j.job["permissions"] = map[string]any{"contents": "read"}
		}
	}
}

func fixInjection(p *Pipeline) {
	if p.Kind == "azure" {
		fixAzureInjection(p)
		return
	}
	if p.Kind != "github" {
		return
	}
	for _, j := range jobs(p.Doc) {
		for _, s := range steps(j.job) {
			run, ok := s["run"].(string)
			if !ok {
				continue
			}
			env := k8s.Map(s["env"])
			if env == nil {
				env = map[string]any{}
				s["env"] = env
			}
			s["run"] = untrusted.ReplaceAllStringFunc(run, func(m string) string {
				sub := untrusted.FindStringSubmatch(m)
				v := "SN_" + strings.Trim(strings.ToUpper(nonAlnum.ReplaceAllString(sub[1], "_")), "_")
				env[v] = m
				return fmt.Sprintf(`"${%s}"`, v)
			})
		}
	}
}

// Rule is one pipeline rule.
type Rule struct {
	ID, Title, Severity string
	Risks               []string
	Check               func(Pipeline) []string // GitHub Actions and GitLab CI
	Solution            string
	Fix                 func(*Pipeline)
	Platform            map[string]func(Pipeline) []string // the same risk read from other CI systems
}

// Run is the rule's check for the pipeline's CI system.
func (r Rule) Run(p Pipeline) []string {
	if p.Kind == "github" || p.Kind == "gitlab" {
		return r.Check(p)
	}
	if f := r.Platform[p.Kind]; f != nil {
		return f(p)
	}
	return nil
}

type checks = map[string]func(Pipeline) []string

func none(Pipeline) []string { return nil }

// Rules are CI001-CI013.
var Rules = []Rule{
	{"CI001", "Poisoned pipeline execution (pull_request_target)", "critical", []string{"CICD-SEC-4"}, ci001,
		"Never check out PR code in pull_request_target/workflow_run; run untrusted code in a plain " +
			"pull_request workflow with no secrets, and pass results through artifacts.", nil, nil},
	{"CI002", "Script injection from event data", "high", []string{"CICD-SEC-4"}, ci002,
		"Pass event fields through env: and quote them in the script (auto-fix).", fixInjection,
		checks{"azure": azInjection}},
	{"CI003", "Over-privileged GITHUB_TOKEN", "medium", []string{"CICD-SEC-5", "CICD-SEC-2"}, ci003,
		"Add a top-level `permissions: contents: read` and grant extra scopes per job only where needed " +
			"(auto-fix).", fixPermissions, nil},
	{"CI004", "Action not pinned to a commit SHA", "medium", []string{"CICD-SEC-8", "CICD-SEC-3"}, ci004,
		"Pin every action to its full 40-character commit SHA (keep the version as a comment) and let " +
			"Dependabot bump it.", nil, checks{"jenkins": jkLibraries}},
	{"CI005", "Self-hosted runner on pull requests", "high", []string{"CICD-SEC-7"}, ci005,
		"Run PR jobs on GitHub-hosted or ephemeral runners; keep self-hosted runners for trusted branches.", nil,
		checks{"azure": azPRSelfHosted, "bitbucket": bbPRSelfHosted}},
	{"CI006", "Long-lived cloud keys in CI", "high", []string{"CICD-SEC-6", "CICD-SEC-2"}, ci006,
		"Switch to OIDC federation (aws-actions/configure-aws-credentials with role-to-assume, GCP Workload " +
			"Identity Federation, Azure federated credentials) and delete the static keys.", nil,
		checks{"jenkins": jkCloudKeys, "azure": azCloudKeys, "bitbucket": bbCloudKeys, "drone": droneCloudKeys}},
	{"CI007", "Credential written in the pipeline file", "critical", []string{"CICD-SEC-6"}, ci007,
		"Rotate the value now, then read it from the CI secret store (`${{ secrets.X }}` / masked " +
			"protected variables).", nil,
		checks{"jenkins": jkLiterals, "azure": azLiterals, "bitbucket": bbLiterals, "drone": droneLiterals}},
	{"CI008", "Deploy without approval gate", "medium", []string{"CICD-SEC-1"}, ci008,
		"Put deploy jobs behind a protected `environment:` with required reviewers and branch rules.", nil,
		checks{"jenkins": jkDeploy, "azure": azDeploy, "bitbucket": bbDeploy, "drone": droneDeploy}},
	{"CI009", "Downloaded script piped to shell", "medium", []string{"CICD-SEC-3"}, ci009,
		"Download to a file, verify its checksum or signature, then run it; or use a pinned package.", nil,
		checks{"jenkins": jkPipe, "azure": azPipe, "bitbucket": bbPipe, "drone": dronePipe}},
	{"CI010", "Unsigned published artifacts", "medium", []string{"CICD-SEC-9"}, ci010,
		"Sign images with cosign (keyless) and publish build provenance (actions/attest-build-provenance); " +
			"verify signatures at admission (SN036).", nil,
		checks{"jenkins": jkSigning, "azure": azSigning, "bitbucket": bbSigning, "drone": droneSigning}},
	{"CI011", "Secret interpolated into a shell command by Groovy", "high", []string{"CICD-SEC-6"}, none,
		"Let the shell read the credential from the step's environment: `sh '...$TOKEN...'` or an escaped " +
			"`\\${TOKEN}` (auto-fix); never \"${TOKEN}\" in a Groovy string.", fixGroovyInterp,
		checks{"jenkins": jkLeaks}},
	{"CI012", "Build runs with host-level privileges", "high", []string{"CICD-SEC-7"}, none,
		"Run builds on ephemeral agents without privileged mode or the host Docker socket (build images with " +
			"kaniko or buildah); give the Jenkins controller 0 executors.", nil,
		checks{"jenkins": jkController, "drone": dronePrivileged}},
	{"CI013", "Pipeline token kept for later steps", "medium", []string{"CICD-SEC-6", "CICD-SEC-5"}, none,
		"Remove persistCredentials: true; give a scoped token only to the one step that pushes.", nil,
		checks{"azure": azPersist}},
}

// Scan runs every pipeline rule.
func Scan(pipes []Pipeline) []rules.Finding {
	out := []rules.Finding{}
	for _, p := range pipes {
		for _, r := range Rules {
			for _, d := range r.Run(p) {
				out = append(out, rules.Finding{RuleID: r.ID, Title: r.Title, Severity: r.Severity,
					Resource: p.Kind + ":" + p.Path, Detail: d, Fixable: r.Fix != nil, Solution: r.Solution, Source: p.Path})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if rules.SeverityOrder[a.Severity] != rules.SeverityOrder[b.Severity] {
			return rules.SeverityOrder[a.Severity] > rules.SeverityOrder[b.Severity]
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Resource < b.Resource
	})
	return out
}

type key struct{ id, res, detail string }

// Fix applies safe fixes to a copy and re-scans: (fixed pipelines, closed findings, still open).
func Fix(pipes []Pipeline) ([]Pipeline, []rules.Finding, []rules.Finding) {
	before := Scan(pipes)
	fixed := make([]Pipeline, len(pipes))
	for i, p := range pipes {
		fixed[i] = p
		if p.Doc != nil {
			fixed[i].Doc = k8s.CloneValue(p.Doc).(map[string]any)
		}
	}
	for i := range fixed {
		p := &fixed[i]
		for _, r := range Rules {
			if r.Fix != nil && len(r.Run(*p)) > 0 {
				r.Fix(p)
			}
		}
	}
	after := Scan(fixed)
	still := map[key]bool{}
	for _, f := range after {
		still[key{f.RuleID, f.Resource, f.Detail}] = true
	}
	closed := []rules.Finding{}
	for _, f := range before {
		if f.Fixable && !still[key{f.RuleID, f.Resource, f.Detail}] {
			closed = append(closed, f)
		}
	}
	return fixed, closed, after
}

// Dump writes a pipeline back, keeping `name:` and `on:` first. Jenkinsfiles and Drone files are text.
func Dump(p Pipeline) ([]byte, error) {
	if p.Kind == "jenkins" || p.Kind == "drone" {
		return []byte(p.Raw), nil
	}
	keys := k8s.Keys(p.Doc)
	var order []string
	for _, k := range []string{"name", "on"} {
		if _, ok := p.Doc[k]; ok {
			order = append(order, k)
		}
	}
	for _, k := range keys {
		if k != "name" && k != "on" {
			order = append(order, k)
		}
	}
	out := map[string]any{}
	for k, v := range p.Doc {
		out[k] = v
	}
	k8s.SetKeys(out, order)
	return k8s.MarshalValue(out)
}

// CoverageRow is one OWASP CI/CD risk.
type CoverageRow struct {
	Risk  string   `json:"risk"`
	Title string   `json:"title"`
	Rules []string `json:"rules"`
	Gap   string   `json:"gap"`
}

// Coverage builds the OWASP CI/CD scoreboard.
func Coverage() []CoverageRow {
	var rows []CoverageRow
	for _, k := range Risks {
		r := CoverageRow{Risk: k, Title: Titles[k], Rules: []string{}, Gap: Gaps[k]}
		for _, rule := range Rules {
			for _, x := range rule.Risks {
				if x == k {
					r.Rules = append(r.Rules, rule.ID)
				}
			}
		}
		rows = append(rows, r)
	}
	return rows
}
