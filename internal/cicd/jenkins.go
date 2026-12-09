package cicd

// Jenkinsfile (declarative or scripted pipeline, Groovy). It is read as text, never run: comments are
// blanked, string literals are found, and each `sh` / `bat` / `powershell` step is matched to its command
// literal. Fixes edit the text in place, so everything else in the file stays as the team wrote it.

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// glit is one Groovy string literal.
type glit struct {
	start, end int    // offsets of the whole literal, quotes included
	q          string // ' " ''' """
	bodyStart  int
	body       string // as written, escapes kept
}

// gstring: double-quoted literals interpolate ${...} and $name in Groovy.
func (l glit) gstring() bool { return l.q == `"` || l.q == `"""` }

// groovyScan returns the string literals, the text with comments blanked, and the text with comments
// and string bodies blanked (quotes kept). Offsets and newlines are the same in all three.
func groovyScan(src string) (lits []glit, code, bare string) {
	n := len(src)
	c := []byte(src)
	b := []byte(src)
	blank := func(buf []byte, from, to int) {
		for k := from; k < to && k < n; k++ {
			if buf[k] != '\n' {
				buf[k] = ' '
			}
		}
	}
	for i := 0; i < n; {
		switch ch := src[i]; {
		case ch == '/' && i+1 < n && src[i+1] == '/':
			j := strings.IndexByte(src[i:], '\n')
			if j < 0 {
				j = n - i
			}
			blank(c, i, i+j)
			blank(b, i, i+j)
			i += j
		case ch == '/' && i+1 < n && src[i+1] == '*':
			j := strings.Index(src[i+2:], "*/")
			end := n
			if j >= 0 {
				end = i + 2 + j + 2
			}
			blank(c, i, end)
			blank(b, i, end)
			i = end
		case ch == '\'' || ch == '"':
			q := string(ch)
			if strings.HasPrefix(src[i:], q+q+q) {
				q = q + q + q
			}
			j := i + len(q)
			for j < n {
				if src[j] == '\\' {
					j += 2
					continue
				}
				if strings.HasPrefix(src[j:], q) || (len(q) == 1 && src[j] == '\n') {
					break
				}
				j++
			}
			if j > n {
				j = n
			}
			end := j
			if strings.HasPrefix(src[j:], q) {
				end = j + len(q)
			}
			lits = append(lits, glit{start: i, end: end, q: q, bodyStart: i + len(q), body: src[i+len(q) : j]})
			blank(b, i+len(q), j)
			i = end
		default:
			i++
		}
	}
	return lits, string(c), string(b)
}

// jstep is one shell step and its command literal.
type jstep struct {
	tool string // sh | bat | powershell | pwsh
	lit  glit
	line int
}

// jenkinsfile is a parsed Jenkinsfile.
type jenkinsfile struct {
	src, code, bare string
	steps           []jstep
	creds           map[string]bool // variables bound from Jenkins credentials (environment of the step)
	awsBinding      bool
}

var (
	jStepRe     = regexp.MustCompile(`\b(sh|bat|powershell|pwsh)\b(?:\s*\(?\s*|\s*\(?[^;{}\n]*\bscript\s*:\s*)$`)
	jCredAssign = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*=\s*credentials\s*\(`)
	jCredVar    = regexp.MustCompile(`\b(variable|usernameVariable|passwordVariable|keyFileVariable|passphraseVariable|` +
		`tokenVariable|accessKeyVariable|secretKeyVariable)\s*:\s*['"]([A-Za-z_]\w*)['"]`)
	jAWSBinding = regexp.MustCompile(`AmazonWebServicesCredentialsBinding|\bwithAWS\s*\(\s*credentials`)
	jInterp     = regexp.MustCompile(`(\\?)\$(?:\{\s*(?:env\.)?([A-Za-z_]\w*)\s*\}|(?:env\.)?([A-Za-z_]\w*))`)
	jController = regexp.MustCompile(`\bagent\s*\{\s*label\s*\(?\s*['"](master|built-in)['"]|\bnode\s*\(\s*(?:label\s*:\s*)?['"](master|built-in)['"]`)
	jLibrary    = regexp.MustCompile(`@Library\s*\(([^)]*)\)|\blibrary\s*\(?\s*(?:identifier\s*:\s*)?(['"][^'"]+['"])`)
	jQuoted     = regexp.MustCompile(`['"]([^'"]+)['"]`)
	jLiteralVar = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*=\s*(['"])([^'"\n$]+)['"]`)
	jInput      = regexp.MustCompile(`\binput\s*(\(|\{|message\s*:|['"])`)
	jPush       = regexp.MustCompile(`\bdocker\.(build|image)\b[^\n]*\.push\s*\(|\.push\s*\(\s*['"]?[\w.-]*['"]?\s*\)`)
	psPipe      = regexp.MustCompile(`(?i)\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|\n]*\|\s*(iex|Invoke-Expression)\b`)
)

func parseJenkins(src string) *jenkinsfile {
	lits, code, bare := groovyScan(src)
	j := &jenkinsfile{src: src, code: code, bare: bare, creds: map[string]bool{}}
	for _, l := range lits {
		from := l.start - 300
		if from < 0 {
			from = 0
		}
		if m := jStepRe.FindStringSubmatch(bare[from:l.start]); m != nil {
			j.steps = append(j.steps, jstep{m[1], l, strings.Count(src[:l.start], "\n") + 1})
		}
	}
	for _, m := range jCredAssign.FindAllStringSubmatch(code, -1) {
		j.creds[m[1]], j.creds[m[1]+"_USR"], j.creds[m[1]+"_PSW"] = true, true, true
	}
	for _, m := range jCredVar.FindAllStringSubmatch(code, -1) {
		j.creds[m[2]] = true
	}
	if jAWSBinding.MatchString(code) {
		j.awsBinding = true
		if !strings.Contains(code, "accessKeyVariable") {
			j.creds["AWS_ACCESS_KEY_ID"], j.creds["AWS_SECRET_ACCESS_KEY"] = true, true
		}
	}
	return j
}

func (j *jenkinsfile) commands() string {
	var parts []string
	for _, s := range j.steps {
		parts = append(parts, s.lit.body)
	}
	return strings.Join(parts, "\n")
}

// leak is one credential that Groovy writes into a step's command line.
type leak struct {
	step       jstep
	name       string
	start, end int // offsets in the file of the $... reference
}

func (j *jenkinsfile) leaks() []leak {
	var out []leak
	for _, s := range j.steps {
		if !s.lit.gstring() {
			continue
		}
		for _, m := range jInterp.FindAllStringSubmatchIndex(s.lit.body, -1) {
			if m[3] > m[2] { // escaped \$: the shell reads it, not Groovy
				continue
			}
			name := ""
			if m[4] >= 0 {
				name = s.lit.body[m[4]:m[5]]
			} else if m[6] >= 0 {
				name = s.lit.body[m[6]:m[7]]
			}
			if j.creds[name] {
				out = append(out, leak{s, name, s.lit.bodyStart + m[0], s.lit.bodyStart + m[1]})
			}
		}
	}
	return out
}

func line(src string, off int) int { return strings.Count(src[:off], "\n") + 1 }

// ---------- checks ----------

func jkLeaks(p Pipeline) []string {
	var hits []string
	for _, l := range parseJenkins(p.Raw).leaks() {
		hits = append(hits, fmt.Sprintf("`%s` step on line %d puts credential %s into the command with Groovy interpolation "+
			"(the secret lands in the process list and can leak into the build log)", l.step.tool, line(p.Raw, l.start), l.name))
	}
	return hits
}

// fixGroovyInterp lets the shell read the credential from the step's environment instead of Groovy.
func fixGroovyInterp(p *Pipeline) {
	if p.Kind != "jenkins" {
		return
	}
	ls := parseJenkins(p.Raw).leaks()
	sort.Slice(ls, func(a, b int) bool { return ls[a].start > ls[b].start })
	s := p.Raw
	for _, l := range ls {
		repl := `\${` + l.name + `}`
		switch l.step.tool {
		case "bat":
			repl = "%" + l.name + "%"
		case "powershell", "pwsh":
			repl = `\$env:` + l.name
		}
		s = s[:l.start] + repl + s[l.end:]
	}
	p.Raw = s
}

func jkController(p Pipeline) []string {
	var hits []string
	j := parseJenkins(p.Raw)
	for _, m := range jController.FindAllStringSubmatchIndex(j.code, -1) {
		hits = append(hits, fmt.Sprintf("pipeline runs on the Jenkins controller (line %d): a build there can read every "+
			"job's secrets and the controller's own files", line(p.Raw, m[0])))
	}
	return hits
}

func jkLibraries(p Pipeline) []string {
	var hits []string
	j := parseJenkins(p.Raw)
	for _, m := range jLibrary.FindAllStringSubmatch(j.code, -1) {
		inner := m[1] + m[2]
		for _, q := range jQuoted.FindAllStringSubmatch(inner, -1) {
			if !sha.MatchString(q[1]) {
				hits = append(hits, fmt.Sprintf("Jenkinsfile loads shared library '%s' by a movable branch or tag, "+
					"not a commit SHA", q[1]))
			}
		}
	}
	return hits
}

// refName: a name that holds the ID of a stored credential, not the secret itself.
func refName(name string) bool {
	u := strings.ToUpper(name)
	return strings.HasSuffix(u, "_ID") || strings.HasSuffix(u, "ID") || strings.Contains(u, "CRED")
}

func jkLiterals(p Pipeline) []string {
	var hits []string
	j := parseJenkins(p.Raw)
	for _, m := range jLiteralVar.FindAllStringSubmatchIndex(j.code, -1) {
		name := j.code[m[2]:m[3]]
		if credName.MatchString(name) && !refName(name) {
			hits = append(hits, fmt.Sprintf("line %d sets %s to a literal value in the Jenkinsfile", line(p.Raw, m[0]), name))
		}
	}
	return hits
}

func jkCloudKeys(p Pipeline) []string {
	j := parseJenkins(p.Raw)
	var found []string
	for k := range j.creds {
		if longLivedName[k] {
			found = append(found, k)
		}
	}
	if j.awsBinding && len(found) == 0 {
		found = append(found, "AWS credentials binding")
	}
	if len(found) == 0 {
		return nil
	}
	sort.Strings(found)
	return []string{fmt.Sprintf("pipeline uses long-lived cloud keys (%s) instead of the agent's short-lived role "+
		"(instance profile / IRSA / workload identity)", strings.Join(found, ", "))}
}

func jkDeploy(p Pipeline) []string {
	j := parseJenkins(p.Raw)
	if m := deployRe.FindString(j.commands()); m != "" && !jInput.MatchString(j.bare) {
		return []string{fmt.Sprintf("pipeline deploys (%s) without an `input` approval step", m)}
	}
	return nil
}

func jkPipe(p Pipeline) []string {
	var hits []string
	for _, s := range parseJenkins(p.Raw).steps {
		if pipeToShell.MatchString(s.lit.body) || psPipe.MatchString(s.lit.body) {
			hits = append(hits, fmt.Sprintf("`%s` step on line %d pipes a downloaded script straight into a shell", s.tool, s.line))
		}
	}
	return hits
}

func jkSigning(p Pipeline) []string {
	j := parseJenkins(p.Raw)
	pushed := imagePush.MatchString(j.commands()) || (strings.Contains(j.code, "docker.") && jPush.MatchString(j.code))
	if pushed && !signing.MatchString(j.code) {
		return []string{"pipeline publishes images without signing or provenance (cosign / build attestation)"}
	}
	return nil
}
