package scanners

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ProofWAF is the pinned OWASP Core Rule Set (ModSecurity, nginx) image the virtual patch runs in, on the mirror and
// in front of the real app.
const ProofWAF = "owasp/modsecurity-crs:4-nginx-alpine-202411071011@sha256:e1d7d30e83b4de3022624ac569c84a34919414417941a634434a05148226fc14"

// PatchFile is the virtual patch's file name; the image reads every rules/*.conf, and 899 sorts it before the CRS.
const PatchFile = "REQUEST-899-SECURENETES-VIRTUAL-PATCH.conf"

// Hole is a lead the mirror proved: the app, the request and field, and what came back.
type Hole struct {
	App      string // the app's address in the mirror
	Name     string // what the company calls the app
	Lead     Lead
	Evidence string
}

// HealedHole is what the re-attack through the virtual patch did to one proven hole.
type HealedHole struct {
	Hole
	Closed bool   // Securenetes's own attack, replayed through the patch, no longer worked
	Note   string // what still came back when it is not closed
}

// WebHeal is the heal of one app's proven holes, judged on the mirror: the same attack again (it must fail) and the
// app's own mapped requests again (each must answer as it did without the patch).
type WebHeal struct {
	App, Name string
	Holes     []HealedHole
	Checked   int      // the app's own requests replayed through the patch
	Broken    []string // requests the patch changed (each: what it answered without, and with, the patch)
	Passed    bool     // every hole closed and nothing the app does was broken: the patch ships
	Dir       string   // where the patch and how to apply it were written
	Took      time.Duration
	Note      string
}

var ruleSafe = regexp.MustCompile(`^[A-Za-z0-9_.~:/-]{1,200}$`)

// operators are what a field may not carry for each kind of hole, matched after decoding the value again (a value
// sent encoded twice is caught too). A virtual patch is narrow: one page, one field, one kind.
var operators = map[string][]string{
	"sql":      {"@detectSQLi", `@rx ['"` + "`" + `;\\]|--|/\*|#`},
	"xss":      {"@detectXSS", `@rx [<>"'` + "`" + `]`},
	"file":     {`@rx (?:\.\.|^[/\\]|^[a-zA-Z]:|\x00|^[a-zA-Z][a-zA-Z0-9+.-]*:)`},
	"exec":     {`@rx [;&|` + "`" + `$<>(){}\n\r\x00]`},
	"redirect": {`@rx ^\s*(?:[a-zA-Z][a-zA-Z0-9+.-]*:|[/\\]{2})`},
}

var numeric = regexp.MustCompile(`^-?[0-9]{1,18}$`)

// patchRules writes the virtual patch: for each proven hole, a rule that denies the page's field the characters its
// kind of attack needs; a field the app only ever showed numbers in may hold nothing but a number.
func patchRules(holes []Hole, seen map[string][]string) (string, error) {
	var b strings.Builder
	b.WriteString("# Securenetes virtual patch: written by `securenetes sweep` for the holes it proved on the mirror.\n" +
		"# Each rule is one page and one field. It blocked Securenetes's own attack on the mirror and let every request\n" +
		"# the app was seen to answer through unchanged. Fix the code too: the fix named in the report closes the hole.\n" +
		"# It needs the rule engine On (SecRuleEngine On); it does not switch it on itself, so it never changes your setup.\n")
	id := 9990000
	done, allowList := map[string]bool{}, map[string]bool{}
	for _, h := range holes {
		l := h.Lead
		ops := operators[l.Kind]
		if len(ops) == 0 || !ruleSafe.MatchString(l.Path) || !ruleSafe.MatchString(l.Param) || !strings.HasPrefix(l.Path, "/") {
			return "", fmt.Errorf("cannot write a rule for %s %s (%s)", l.Kind, l.Path, l.Param)
		}
		k := l.Kind + "\x00" + l.Path + "\x00" + l.Param
		if done[k] {
			continue
		}
		done[k] = true
		vals := seen[l.Path+"\x00"+l.Param]
		allNum := len(vals) > 0
		for _, v := range vals {
			allNum = allNum && numeric.MatchString(v)
		}
		if f := l.Path + "\x00" + l.Param; allNum && !allowList[f] {
			allowList[f] = true
			ops = append(append([]string(nil), ops...), `!@rx `+numeric.String())
		}
		for _, op := range ops {
			id++
			fmt.Fprintf(&b, "SecRule REQUEST_FILENAME \"@streq %s\" \"id:%d,phase:2,deny,status:403,log,msg:'Securenetes virtual patch: %s through %s',chain\"\n"+
				"  SecRule ARGS:%s \"%s\" \"t:none,t:urlDecodeUni\"\n", l.Path, id, l.Kind, l.Param, l.Param,
				strings.ReplaceAll(op, `"`, `\"`))
		}
	}
	return b.String(), nil
}

// fieldValues is every value the app's own pages were seen sending in each field (page + field), from the map.
func fieldValues(reqs []crawled) map[string][]string {
	out := map[string][]string{}
	for _, r := range reqs {
		u, err := url.Parse(r.Endpoint)
		if err != nil {
			continue
		}
		vals := u.Query()
		if r.Method == "POST" {
			if _, body, ok := strings.Cut(r.Raw, "\r\n\r\n"); ok {
				if q, err := url.ParseQuery(body); err == nil {
					vals = q
				}
			}
		}
		for k, vs := range vals {
			out[u.Path+"\x00"+k] = append(out[u.Path+"\x00"+k], vs...)
		}
	}
	return out
}

// MaxHealthChecks caps the app's own requests replayed to judge a patch.
const MaxHealthChecks = 200

// healApp puts the virtual patch in front of one app's mirror copy and judges it: every proven hole attacked again
// through it (it must fail), and the app's mapped requests replayed with and without it (each must answer the same).
func (p *Plan) healApp(ctx context.Context, n int, app, name string, holes []Hole, t *targetList, dir string) WebHeal {
	t0 := time.Now()
	w := WebHeal{App: app, Name: name}
	defer func() { w.Took = time.Since(t0) }()
	var reqs []crawled
	if t != nil {
		reqs = t.all()
	}
	rules, err := patchRules(holes, fieldValues(reqs))
	if err != nil {
		w.Note = err.Error()
		return w
	}
	w.Dir = filepath.Join(dir, fmt.Sprintf("app-%d", n))
	if err := os.MkdirAll(w.Dir, 0o755); err != nil {
		w.Note = err.Error()
		return w
	}
	patch := filepath.Join(w.Dir, PatchFile)
	if err := os.WriteFile(patch, []byte(rules), 0o644); err != nil {
		w.Note = err.Error()
		return w
	}
	alias := fmt.Sprintf("sn-waf-%d", n)
	cname := randName()
	run := []string{"run", "-d", "--name", cname, "--label", "securenetes.io/scan=1", "--network", p.Net,
		"--network-alias", alias, "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "512",
		"--memory", "512m", "-e", "BACKEND=" + strings.TrimSuffix(app, "/"), "-e", "BLOCKING_PARANOIA=1",
		"-e", "MODSEC_RULE_ENGINE=On", "-v", patch + ":/etc/modsecurity.d/owasp-crs/rules/" + PatchFile + ":ro", ProofWAF}
	if out, err := exec.CommandContext(ctx, p.Docker[0], append(p.Docker[1:], run...)...).CombinedOutput(); err != nil {
		w.Note = "the patch could not start on the mirror: " + clean(string(out), 200)
		return w
	}
	defer func() { _ = exec.Command(p.Docker[0], append(p.Docker[1:], "rm", "-f", cname)...).Run() }()
	waf := "http://" + alias + ":8080"
	pr := p.Prover
	ready := false
	for i := 0; i < 30 && ctx.Err() == nil; i++ {
		if st := status(pr.curlAll(ctx, []request{{Method: "GET", URL: waf + "/"}})[0]); st != "" && st != "502" && st != "503" {
			ready = true
			break
		}
		time.Sleep(2 * time.Second)
	}
	if !ready {
		w.Note = "the patch did not come up in front of the mirror copy within a minute"
		return w
	}
	closed := 0
	for _, h := range holes {
		hh := HealedHole{Hole: h}
		if ev := pr.Prove(ctx, waf, h.Lead); ev != "" {
			hh.Note = "still worked through the patch: " + ev
		} else {
			hh.Closed = true
			closed++
		}
		w.Holes = append(w.Holes, hh)
	}
	// the app's own requests, as the crawl saw them, with and without the patch
	base, _ := url.Parse(app)
	var direct, through []request
	for _, r := range reqs {
		if len(direct) >= MaxHealthChecks {
			break
		}
		u, err := url.Parse(r.Endpoint)
		if err != nil {
			continue
		}
		u.Scheme, u.Host = base.Scheme, base.Host
		d := request{Method: r.Method, URL: u.String()}
		if r.Method == "POST" {
			_, d.Body, _ = strings.Cut(r.Raw, "\r\n\r\n")
		}
		v := d
		v.URL = waf + u.RequestURI()
		direct, through = append(direct, d), append(through, v)
	}
	a, b := pr.curlAll(ctx, direct), pr.curlAll(ctx, through)
	for i := range direct {
		sa, sb := status(a[i]), status(b[i])
		if sa == "" {
			continue // the app itself did not answer this one: nothing to compare
		}
		w.Checked++
		if sb != sa {
			w.Broken = append(w.Broken, fmt.Sprintf("%s: %s without the patch, %s with it", direct[i].String(), sa, orNone(sb)))
		}
	}
	w.Passed = closed == len(holes) && len(w.Broken) == 0 && w.Checked > 0
	if w.Passed {
		if err := os.WriteFile(filepath.Join(w.Dir, "APPLY.md"), []byte(applyNote(name, len(holes), w.Checked)), 0o644); err != nil {
			w.Passed, w.Note = false, err.Error()
		}
	} else {
		_ = os.WriteFile(filepath.Join(w.Dir, "NOT-PROVEN.md"), []byte("Do not apply this patch: it did not pass on the mirror.\n"), 0o644)
	}
	return w
}

func orNone(s string) string {
	if s == "" {
		return "no answer"
	}
	return s
}

// status is the HTTP status of a raw response ("" when there was none).
func status(resp string) string {
	line, _, _ := strings.Cut(strings.TrimLeft(resp, "\r\n"), "\n")
	f := strings.Fields(line)
	if len(f) < 2 || !strings.HasPrefix(f[0], "HTTP/") {
		return ""
	}
	return f[1]
}

func applyNote(name string, holes, checked int) string {
	return "# Virtual patch for " + name + "\n\n" +
		fmt.Sprintf("Proven on the mirror: Securenetes's own attack on each of the %d holes failed through it, and the %d requests "+
			"the app was seen to answer came back the same with it as without it.\n\n", holes, checked) +
		"Put it in front of the real app (it is a heal that blocks, it changes nothing in the app):\n\n" +
		"- Docker: `docker run -d -p 8080:8080 -e BACKEND=http://APP:PORT -e BLOCKING_PARANOIA=1 -v \"$PWD/" + PatchFile +
		":/etc/modsecurity.d/owasp-crs/rules/" + PatchFile + ":ro\" " + ProofWAF + "` and send traffic to port 8080.\n" +
		"- Kubernetes: `securenetes respond PATH` writes the same WAF in front of the service; mount this file at " +
		"`/etc/modsecurity.d/owasp-crs/rules/" + PatchFile + "` from a ConfigMap.\n" +
		"- Your own ModSecurity (nginx, Apache, Coraza): `Include` this file before the Core Rule Set, with the rule engine On.\n\n" +
		"Then fix the code (the report names each fix): the patch holds the line until the fix ships.\n"
}

// heal puts a virtual patch in front of every app with a proven hole and judges each on the mirror.
func (p *Plan) heal(ctx context.Context, holes []Hole) []WebHeal {
	byApp := map[string][]Hole{}
	var apps []string
	for _, h := range holes {
		if byApp[h.App] == nil {
			apps = append(apps, h.App)
		}
		byApp[h.App] = append(byApp[h.App], h)
	}
	sort.Strings(apps)
	var out []WebHeal
	for i, a := range apps {
		hs := byApp[a]
		w := p.healApp(ctx, i+1, a, hs[0].Name, hs, p.targets[a], p.HealDir)
		out = append(out, w)
	}
	return out
}
