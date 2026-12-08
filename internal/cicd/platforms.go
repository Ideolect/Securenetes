package cicd

// Azure Pipelines (azure-pipelines.yml), Bitbucket Pipelines (bitbucket-pipelines.yml) and Drone (.drone.yml):
// the same OWASP CI/CD risks as GitHub Actions and GitLab CI, read from each platform's own file layout.

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/mzpworkspace/securenetes/internal/k8s"
)

// longLivedName: static cloud keys that short-lived federation (OIDC / workload identity) replaces.
var longLivedName = map[string]bool{"AWS_ACCESS_KEY_ID": true, "AWS_SECRET_ACCESS_KEY": true, "GCP_SA_KEY": true,
	"GOOGLE_CREDENTIALS": true, "GOOGLE_APPLICATION_CREDENTIALS": true, "AZURE_CREDENTIALS": true, "AZURE_CLIENT_SECRET": true}

var (
	azMacroKey     = regexp.MustCompile(`\$\((AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|GCP_SA_KEY|GOOGLE_CREDENTIALS|AZURE_CREDENTIALS|AZURE_CLIENT_SECRET)\)`)
	shellVarKey    = regexp.MustCompile(`\$\{?(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|GCP_SA_KEY|GOOGLE_CREDENTIALS|AZURE_CREDENTIALS|AZURE_CLIENT_SECRET)\b`)
	azUntrusted    = regexp.MustCompile(`\$\((Build\.SourceVersionMessage|Build\.SourceBranch|Build\.SourceBranchName|Build\.SourceVersionAuthor|Build\.RequestedFor|System\.PullRequest\.SourceBranch|System\.PullRequest\.SourceBranchName)\)`)
	azDeployTask   = regexp.MustCompile(`^(KubernetesManifest|HelmDeploy|Kubernetes|AzureWebApp|AzureRmWebAppDeployment|AzureFunctionApp|AzureWebAppContainer|AzureContainerApps|TerraformTask\w*)@\d+$`)
	azLinux        = regexp.MustCompile(`(?i)ubuntu|macos`)
	exportLit      = regexp.MustCompile(`(?m)\bexport\s+([A-Za-z_]\w*)=(['"]?)([^\s'"$]+)`)
	bbDeployPipe   = regexp.MustCompile(`^atlassian/[\w-]*(deploy|kubectl-run|helm)[\w-]*:`)
	bbPushPipe     = regexp.MustCompile(`^atlassian/[\w-]*(push-image|docker-push)[\w-]*:`)
	droneDeployImg = regexp.MustCompile(`(?i)drone-(helm\w*|kubernetes|kube\w*|ecs\w*)|^plugins/(ecs|helm\w*)(:|$)`)
	dronePush      = regexp.MustCompile(`^plugins/(docker|ecr|gcr|acr|kaniko|kaniko-ecr|kaniko-gcr)(:|$)`)
)

func literalCreds(m map[string]any, where string) []string {
	var hits []string
	for _, k := range k8s.Keys(m) {
		v, ok := m[k].(string)
		if !ok || v == "" || strings.HasPrefix(v, "$") || strings.Contains(v, "$(") || strings.Contains(v, "${") {
			continue
		}
		if credName.MatchString(k) && !refName(k) {
			hits = append(hits, fmt.Sprintf("%s sets %s to a literal value in the pipeline file", where, k))
		}
	}
	return hits
}

func exportedCreds(script, where string) []string {
	var hits []string
	for _, m := range exportLit.FindAllStringSubmatch(script, -1) {
		if credName.MatchString(m[1]) && !refName(m[1]) {
			hits = append(hits, fmt.Sprintf("%s exports %s as a literal value in the pipeline file", where, m[1]))
		}
	}
	return hits
}

func keysFound(found map[string]bool, how string) []string {
	if len(found) == 0 {
		return nil
	}
	var names []string
	for k := range found {
		names = append(names, k)
	}
	sort.Strings(names)
	return []string{fmt.Sprintf("pipeline uses long-lived cloud keys (%s) instead of %s", strings.Join(names, ", "), how)}
}

func pipeHits(script, where string) []string {
	if pipeToShell.MatchString(script) || psPipe.MatchString(script) {
		return []string{where + " pipes a downloaded script straight into a shell"}
	}
	return nil
}

const unsigned = "pipeline publishes images without signing or provenance (cosign / build attestation)"

// ---------- Azure Pipelines ----------

type azJob struct {
	name   string
	deploy bool // a deployment job: approvals and checks hang on its environment
	env    string
	job    map[string]any
	pool   any
	top    bool // steps written at the top of the file
}

func azureJobs(doc map[string]any) []azJob {
	var out []azJob
	topPool := doc["pool"]
	if _, ok := doc["steps"]; ok {
		out = append(out, azJob{name: "(pipeline)", job: doc, pool: topPool, top: true})
	}
	add := func(list, pool any) {
		for _, x := range k8s.List(list) {
			m := k8s.Map(x)
			if m == nil {
				continue
			}
			j := azJob{name: str(m["job"]), job: m, pool: m["pool"]}
			if d := str(m["deployment"]); d != "" {
				j.name, j.deploy = d, true
				j.env = str(m["environment"])
				if e := k8s.Map(m["environment"]); e != nil {
					j.env = str(e["name"])
				}
			}
			if j.name == "" {
				j.name = "(job)"
			}
			if j.pool == nil {
				j.pool = pool
			}
			out = append(out, j)
		}
	}
	add(doc["jobs"], topPool)
	for _, s := range k8s.List(doc["stages"]) {
		if sm := k8s.Map(s); sm != nil {
			pool := sm["pool"]
			if pool == nil {
				pool = topPool
			}
			add(sm["jobs"], pool)
		}
	}
	return out
}

// azSteps: every step of a job, deployment strategies included (deploy, preDeploy, on.success ...).
func azSteps(j azJob) []map[string]any {
	var out []map[string]any
	if j.top {
		for _, s := range k8s.List(j.job["steps"]) {
			if m := k8s.Map(s); m != nil {
				out = append(out, m)
			}
		}
		return out
	}
	var walk func(m map[string]any)
	walk = func(m map[string]any) {
		for _, k := range k8s.Keys(m) {
			if k == "steps" {
				for _, s := range k8s.List(m[k]) {
					if sm := k8s.Map(s); sm != nil {
						out = append(out, sm)
					}
				}
			} else if sub := k8s.Map(m[k]); sub != nil {
				walk(sub)
			}
		}
	}
	walk(j.job)
	return out
}

// azScript is a step's inline script and the shell that runs it.
func azScript(s map[string]any) (script, shell string) {
	for _, k := range []string{"bash", "script", "pwsh", "powershell"} {
		if v, ok := s[k].(string); ok {
			return v, k
		}
	}
	in := k8s.Map(s["inputs"])
	for _, k := range []string{"inlineScript", "script", "Inline", "inline"} {
		if v, ok := in[k].(string); ok {
			return v, "task"
		}
	}
	return "", ""
}

func azHosted(pool any) (hosted bool, name string) {
	switch p := pool.(type) {
	case nil:
		return true, ""
	case string:
		return false, p
	case map[string]any:
		if k8s.Truthy(p["vmImage"]) {
			return true, ""
		}
		return false, str(p["name"])
	}
	return true, ""
}

func azLinuxPool(pool any) bool {
	if pool == nil {
		return true // the default pool runs ubuntu-latest
	}
	return azLinux.MatchString(str(k8s.Map(pool)["vmImage"]))
}

func azVars(v any) [][2]string {
	var out [][2]string
	if m := k8s.Map(v); m != nil {
		for _, k := range k8s.Keys(m) {
			out = append(out, [2]string{k, str(m[k])})
		}
		return out
	}
	for _, x := range k8s.List(v) {
		if m := k8s.Map(x); m != nil && k8s.Truthy(m["name"]) {
			out = append(out, [2]string{str(m["name"]), str(m["value"])})
		}
	}
	return out
}

func azInjection(p Pipeline) []string {
	var hits []string
	for _, j := range azureJobs(p.Doc) {
		for i, s := range azSteps(j) {
			sc, _ := azScript(s)
			for _, m := range azUntrusted.FindAllStringSubmatch(sc, -1) {
				hits = append(hits, fmt.Sprintf("job '%s' step %d puts attacker-controlled $(%s) straight into a script", j.name, i+1, m[1]))
			}
		}
	}
	return hits
}

// fixAzureInjection moves attacker-controlled macros into env: and quotes them, for the shells it can
// rewrite safely (bash, pwsh/powershell, and script: on a Linux or macOS pool). Task inline scripts stay manual.
func fixAzureInjection(p *Pipeline) {
	for _, j := range azureJobs(p.Doc) {
		for _, s := range azSteps(j) {
			sc, shell := azScript(s)
			if shell == "task" || shell == "" || (shell == "script" && !azLinuxPool(j.pool)) || !azUntrusted.MatchString(sc) {
				continue
			}
			env := k8s.Map(s["env"])
			if env == nil {
				env = map[string]any{}
				k8s.SetKeys(s, append(k8s.Keys(s), "env"))
				s["env"] = env
			}
			s[shell] = azUntrusted.ReplaceAllStringFunc(sc, func(m string) string {
				sub := azUntrusted.FindStringSubmatch(m)
				v := "SN_" + strings.Trim(strings.ToUpper(nonAlnum.ReplaceAllString(sub[1], "_")), "_")
				if _, ok := env[v]; !ok {
					k8s.SetKeys(env, append(k8s.Keys(env), v))
				}
				env[v] = m
				if shell == "pwsh" || shell == "powershell" {
					return "$env:" + v
				}
				return fmt.Sprintf(`"${%s}"`, v)
			})
		}
	}
}

func azPRSelfHosted(p Pipeline) []string {
	if strings.EqualFold(str(p.Doc["pr"]), "none") {
		return nil
	}
	var hits []string
	for _, j := range azureJobs(p.Doc) {
		if hosted, name := azHosted(j.pool); !hosted {
			hits = append(hits, fmt.Sprintf("job '%s' runs pull-request builds on self-hosted agent pool '%s' "+
				"(PR builds are on unless `pr: none`)", j.name, name))
		}
	}
	return hits
}

func azCloudKeys(p Pipeline) []string {
	found := map[string]bool{}
	for _, m := range azMacroKey.FindAllStringSubmatch(text(p.Doc), -1) {
		found[m[1]] = true
	}
	return keysFound(found, "workload identity federation (a federated service connection)")
}

func azLiterals(p Pipeline) []string {
	var hits []string
	check := func(v any, where string) {
		m := map[string]any{}
		var keys []string
		for _, kv := range azVars(v) {
			m[kv[0]] = kv[1]
			keys = append(keys, kv[0])
		}
		k8s.SetKeys(m, keys)
		hits = append(hits, literalCreds(m, where)...)
	}
	check(p.Doc["variables"], "pipeline variables")
	for _, s := range k8s.List(p.Doc["stages"]) {
		if sm := k8s.Map(s); sm != nil {
			check(sm["variables"], fmt.Sprintf("stage '%s' variables", str(sm["stage"])))
		}
	}
	for _, j := range azureJobs(p.Doc) {
		if !j.top {
			check(j.job["variables"], fmt.Sprintf("job '%s' variables", j.name))
		}
		for _, s := range azSteps(j) {
			sc, _ := azScript(s)
			hits = append(hits, exportedCreds(sc, fmt.Sprintf("job '%s'", j.name))...)
		}
	}
	return hits
}

func azDeploy(p Pipeline) []string {
	var hits []string
	for _, j := range azureJobs(p.Doc) {
		if j.deploy && j.env != "" {
			continue
		}
		for _, s := range azSteps(j) {
			sc, _ := azScript(s)
			if deployRe.MatchString(sc) || azDeployTask.MatchString(str(s["task"])) {
				hits = append(hits, fmt.Sprintf("job '%s' deploys without a deployment job and `environment:` "+
					"(no approvals or checks)", j.name))
				break
			}
		}
	}
	return hits
}

func azPipe(p Pipeline) []string {
	var hits []string
	for _, j := range azureJobs(p.Doc) {
		for i, s := range azSteps(j) {
			sc, _ := azScript(s)
			hits = append(hits, pipeHits(sc, fmt.Sprintf("job '%s' step %d", j.name, i+1))...)
		}
	}
	return hits
}

func azSigning(p Pipeline) []string {
	pushed := false
	for _, j := range azureJobs(p.Doc) {
		for _, s := range azSteps(j) {
			sc, _ := azScript(s)
			cmd := str(k8s.Map(s["inputs"])["command"])
			if imagePush.MatchString(sc) || (strings.HasPrefix(str(s["task"]), "Docker@") && (cmd == "push" || cmd == "buildAndPush")) {
				pushed = true
			}
		}
	}
	if pushed && !signing.MatchString(text(p.Doc)) {
		return []string{unsigned}
	}
	return nil
}

func azPersist(p Pipeline) []string {
	var hits []string
	for _, j := range azureJobs(p.Doc) {
		for _, s := range azSteps(j) {
			if k8s.Truthy(s["checkout"]) && k8s.Truthy(s["persistCredentials"]) {
				hits = append(hits, fmt.Sprintf("job '%s' keeps the pipeline's access token in .git/config for every later "+
					"step (persistCredentials: true)", j.name))
			}
		}
	}
	return hits
}

// ---------- Bitbucket Pipelines ----------

type bbStep struct {
	where string // section and step name
	pr    bool   // runs for pull requests
	step  map[string]any
}

func bitbucketSteps(doc map[string]any) []bbStep {
	var out []bbStep
	var walk func(items any, section string, pr bool)
	walk = func(items any, section string, pr bool) {
		for _, x := range k8s.List(items) {
			m := k8s.Map(x)
			switch {
			case m == nil:
			case k8s.Map(m["step"]) != nil:
				s := k8s.Map(m["step"])
				name := str(s["name"])
				if name == "" {
					name = fmt.Sprintf("step %d", len(out)+1)
				}
				out = append(out, bbStep{fmt.Sprintf("%s step '%s'", section, name), pr, s})
			case m["parallel"] != nil:
				if pm := k8s.Map(m["parallel"]); pm != nil {
					walk(pm["steps"], section, pr)
				} else {
					walk(m["parallel"], section, pr)
				}
			case k8s.Map(m["stage"]) != nil:
				walk(k8s.Map(m["stage"])["steps"], section, pr)
			}
		}
	}
	pl := k8s.Map(doc["pipelines"])
	for _, sec := range k8s.Keys(pl) {
		if sec == "default" {
			walk(pl[sec], "default", false)
			continue
		}
		branches := k8s.Map(pl[sec])
		for _, b := range k8s.Keys(branches) {
			walk(branches[b], fmt.Sprintf("%s '%s'", sec, b), sec == "pull-requests")
		}
	}
	return out
}

// bbScript: the shell lines of a step; pipes are returned apart.
func bbScript(s map[string]any) (lines []string, pipes []map[string]any) {
	for _, k := range []string{"script", "after-script"} {
		for _, x := range k8s.List(s[k]) {
			if m := k8s.Map(x); m != nil {
				pipes = append(pipes, m)
			} else {
				lines = append(lines, str(x))
			}
		}
	}
	return lines, pipes
}

func bbPRSelfHosted(p Pipeline) []string {
	var hits []string
	for _, s := range bitbucketSteps(p.Doc) {
		if !s.pr {
			continue
		}
		labels := k8s.List(s.step["runs-on"])
		if labels == nil && s.step["runs-on"] != nil {
			labels = []any{s.step["runs-on"]}
		}
		for _, l := range labels {
			if str(l) == "self.hosted" {
				hits = append(hits, s.where+" runs pull-request code on a self-hosted runner (persistent machine, internal network)")
				break
			}
		}
	}
	return hits
}

func bbCloudKeys(p Pipeline) []string {
	found := map[string]bool{}
	for _, s := range bitbucketSteps(p.Doc) {
		if k8s.Truthy(s.step["oidc"]) {
			continue
		}
		for _, m := range shellVarKey.FindAllStringSubmatch(text(s.step), -1) {
			found[m[1]] = true
		}
	}
	return keysFound(found, "OpenID Connect (`oidc: true` and a role to assume)")
}

func bbLiterals(p Pipeline) []string {
	var hits []string
	for _, s := range bitbucketSteps(p.Doc) {
		lines, pipes := bbScript(s.step)
		hits = append(hits, exportedCreds(strings.Join(lines, "\n"), s.where)...)
		for _, pm := range pipes {
			hits = append(hits, literalCreds(k8s.Map(pm["variables"]), s.where+" pipe "+str(pm["pipe"]))...)
		}
	}
	for _, name := range k8s.Keys(k8s.Map(k8s.Map(p.Doc["pipelines"])["custom"])) {
		for _, x := range k8s.List(k8s.Map(k8s.Map(p.Doc["pipelines"])["custom"])[name]) {
			for _, v := range k8s.List(k8s.Map(x)["variables"]) {
				vm := k8s.Map(v)
				if vm != nil {
					hits = append(hits, literalCreds(map[string]any{str(vm["name"]): vm["default"]},
						fmt.Sprintf("custom pipeline '%s' variable default", name))...)
				}
			}
		}
	}
	return hits
}

func bbDeploy(p Pipeline) []string {
	var hits []string
	for _, s := range bitbucketSteps(p.Doc) {
		if k8s.Truthy(s.step["deployment"]) || str(s.step["trigger"]) == "manual" {
			continue
		}
		lines, pipes := bbScript(s.step)
		deploys := deployRe.MatchString(strings.Join(lines, "\n"))
		for _, pm := range pipes {
			deploys = deploys || bbDeployPipe.MatchString(str(pm["pipe"]))
		}
		if deploys {
			hits = append(hits, s.where+" deploys without a `deployment:` environment or a manual trigger (no approval)")
		}
	}
	return hits
}

func bbPipe(p Pipeline) []string {
	var hits []string
	for _, s := range bitbucketSteps(p.Doc) {
		lines, _ := bbScript(s.step)
		hits = append(hits, pipeHits(strings.Join(lines, "\n"), s.where)...)
	}
	return hits
}

func bbSigning(p Pipeline) []string {
	pushed := false
	for _, s := range bitbucketSteps(p.Doc) {
		lines, pipes := bbScript(s.step)
		pushed = pushed || imagePush.MatchString(strings.Join(lines, "\n"))
		for _, pm := range pipes {
			pushed = pushed || bbPushPipe.MatchString(str(pm["pipe"]))
		}
	}
	if pushed && !signing.MatchString(text(p.Doc)) {
		return []string{unsigned}
	}
	return nil
}

// ---------- Drone ----------

type droneStep struct {
	where    string
	pipeline map[string]any
	step     map[string]any
}

func droneSteps(p Pipeline) []droneStep {
	var out []droneStep
	for _, d := range p.Docs {
		for i, x := range k8s.List(d["steps"]) {
			if s := k8s.Map(x); s != nil {
				name := str(s["name"])
				if name == "" {
					name = fmt.Sprintf("%d", i+1)
				}
				out = append(out, droneStep{fmt.Sprintf("pipeline '%s' step '%s'", str(d["name"]), name), d, s})
			}
		}
	}
	return out
}

func droneCommands(s map[string]any) string {
	var lines []string
	for _, c := range k8s.List(s["commands"]) {
		lines = append(lines, str(c))
	}
	return strings.Join(lines, "\n")
}

// events a trigger or when block lists (string, list, or include:).
func events(m map[string]any) []string {
	var out []string
	ev := m["event"]
	if em := k8s.Map(ev); em != nil {
		ev = em["include"]
	}
	if s, ok := ev.(string); ok {
		return []string{s}
	}
	for _, e := range k8s.List(ev) {
		out = append(out, str(e))
	}
	return out
}

func has(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func droneCloudKeys(p Pipeline) []string {
	found := map[string]bool{}
	for _, s := range droneSteps(p) {
		for _, block := range []string{"environment", "settings"} {
			for _, v := range k8s.Map(s.step[block]) {
				if ref := str(k8s.Map(v)["from_secret"]); longLivedName[strings.ToUpper(ref)] {
					found[ref] = true
				}
			}
		}
	}
	return keysFound(found, "the runner's short-lived role (instance profile / IRSA / workload identity)")
}

func droneLiterals(p Pipeline) []string {
	var hits []string
	for _, s := range droneSteps(p) {
		hits = append(hits, literalCreds(k8s.Map(s.step["environment"]), s.where+" environment")...)
		hits = append(hits, literalCreds(k8s.Map(s.step["settings"]), s.where+" settings")...)
		hits = append(hits, exportedCreds(droneCommands(s.step), s.where)...)
	}
	return hits
}

func droneDeploy(p Pipeline) []string {
	var hits []string
	for _, s := range droneSteps(p) {
		if has(events(k8s.Map(s.pipeline["trigger"])), "promote") || has(events(k8s.Map(s.step["when"])), "promote") {
			continue
		}
		if deployRe.MatchString(droneCommands(s.step)) || droneDeployImg.MatchString(str(s.step["image"])) {
			hits = append(hits, s.where+" deploys without a promotion gate (trigger on `event: promote`)")
		}
	}
	return hits
}

func dronePipe(p Pipeline) []string {
	var hits []string
	for _, s := range droneSteps(p) {
		hits = append(hits, pipeHits(droneCommands(s.step), s.where)...)
	}
	return hits
}

func droneSigning(p Pipeline) []string {
	pushed := false
	for _, s := range droneSteps(p) {
		pushed = pushed || dronePush.MatchString(str(s.step["image"])) || imagePush.MatchString(droneCommands(s.step))
	}
	if pushed && !signing.MatchString(p.Raw) {
		return []string{unsigned}
	}
	return nil
}

func dronePrivileged(p Pipeline) []string {
	var hits []string
	for _, s := range droneSteps(p) {
		if k8s.Truthy(s.step["privileged"]) {
			hits = append(hits, s.where+" runs privileged (root on the runner host)")
		}
		host := map[string]string{}
		for _, v := range k8s.List(s.pipeline["volumes"]) {
			if vm := k8s.Map(v); vm != nil {
				host[str(vm["name"])] = str(k8s.Map(vm["host"])["path"])
			}
		}
		for _, v := range k8s.List(s.step["volumes"]) {
			if path := host[str(k8s.Map(v)["name"])]; strings.HasSuffix(path, "docker.sock") {
				hits = append(hits, s.where+" mounts the host Docker socket (root on the runner host)")
			}
		}
	}
	return hits
}
