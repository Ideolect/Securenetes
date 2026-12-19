package scanners

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/mzpworkspace/securenetes/internal/rules"
)

// Lead is one thing a scanner reported. It is a lead, not a proven bug, until the mirror proves it.
type Lead struct {
	ID       string // the scanner's own id (CVE, rule, template, plugin)
	Name     string
	Severity string // critical, high, medium, low, info
	Where    string // file:line or URL
	Fix      string // what the scanner says fixes it (may be empty)
	Ref      string // the scanner's https reference for it (may be empty)
	Count    int    // how many places (one lead per id and place group)

	// Where the attack went in, for the mirror to prove it (web leads only).
	Kind   string // sql, xss, file, exec, redirect ("" when the mirror has no proof for this kind yet)
	Method string
	Path   string
	Param  string
	Proven string // the mirror's evidence, once it proved the lead ("" while it is a lead)

	CWE     string   // the weakness (CWE-89), when the scanner names one
	Aliases []string // the same bug's other advisory ids (a CVE's GHSA), so two scanners' ids join up
}

// What a lead may keep: never a snippet, a request, a response or anything that looks like a key.
var (
	tokenRe = regexp.MustCompile(`[A-Za-z0-9+]{20,}`) // one unbroken run: keys are; GHSA/UUID-style ids are not
	tagRe   = regexp.MustCompile(`<[^>]*>`)
	spaceRe = regexp.MustCompile(`\s+`)
)

// cleanID keeps a scanner's own id (CVE, GHSA, rule, template, plugin) as written, minus control characters.
func cleanID(s string, n int) string {
	s = strings.TrimSpace(spaceRe.ReplaceAllString(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s), " "))
	if r := []rune(s); len(r) > n {
		s = string(r[:n-1]) + "…"
	}
	return s
}

// clean makes scanner text safe to store and show: tags and whitespace go, anything key-shaped (a long unbroken run
// of letters and digits) is redacted, and the result is cut to n runes.
func clean(s string, n int) string {
	s = html.UnescapeString(tagRe.ReplaceAllString(s, " "))
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = tokenRe.ReplaceAllStringFunc(s, func(t string) string {
		letters, digits := strings.IndexFunc(t, func(r rune) bool { return r >= 'A' && r <= 'z' }) >= 0,
			strings.IndexFunc(t, func(r rune) bool { return r >= '0' && r <= '9' }) >= 0
		if letters && digits {
			return "[redacted]"
		}
		return t
	})
	s = strings.TrimSpace(spaceRe.ReplaceAllString(s, " "))
	if r := []rune(s); len(r) > n {
		s = string(r[:n-1]) + "…"
	}
	return s
}

func sevFromScore(f float64) string {
	switch {
	case f >= 9:
		return "critical"
	case f >= 7:
		return "high"
	case f >= 4:
		return "medium"
	case f > 0:
		return "low"
	}
	return "info"
}

func sevFromLevel(l string) string {
	switch l {
	case "error":
		return "high"
	case "warning":
		return "medium"
	case "note":
		return "low"
	}
	return "info"
}

// MaxParseBytes bounds one scanner output read into memory. Scanner reports, even big ones, stay far below it.
const MaxParseBytes = 64 << 20

// Parse reads one scanner output. src is where the files were mounted, so paths read as the company's own.
func Parse(format string, raw []byte) ([]Lead, error) {
	if len(raw) > MaxParseBytes {
		return nil, fmt.Errorf("scanner output too large: %d bytes (max %d)", len(raw), MaxParseBytes)
	}
	var leads []Lead
	var err error
	switch format {
	case SARIF:
		leads, err = parseSARIF(raw)
	case Nuclei:
		leads, err = parseNuclei(raw)
	case ZAP:
		leads, err = parseZAP(raw)
	case Wapiti:
		leads, err = parseWapiti(raw)
	case Nikto:
		leads, err = parseNikto(raw)
	case Sqlmap:
		leads, err = parseSqlmap(raw)
	case Nmap:
		leads, err = parseNmap(raw)
	case SwarmJSON:
		leads, err = parseSwarm(raw)
	case JSON:
		return nil, fmt.Errorf("a json report is read through its catalog entry's field map")
	default:
		return nil, fmt.Errorf("unknown format %q", format)
	}
	if err != nil {
		return nil, err
	}
	return merge(leads), nil
}

// merge folds repeats (same id, name and place) into one lead with a count.
func merge(in []Lead) []Lead {
	idx := map[string]int{}
	var out []Lead
	for _, l := range in {
		k := l.ID + "\x00" + l.Where
		if i, ok := idx[k]; ok {
			out[i].Count += max(l.Count, 1)
			continue
		}
		if l.Count < 1 {
			l.Count = 1
		}
		idx[k] = len(out)
		out = append(out, l)
	}
	return out
}

func parseSARIF(raw []byte) ([]Lead, error) {
	type text struct {
		Text string `json:"text"`
	}
	type rule struct {
		ID         string                 `json:"id"`
		Name       string                 `json:"name"`
		Short      text                   `json:"shortDescription"`
		Help       text                   `json:"help"`
		HelpURI    string                 `json:"helpUri"`
		Default    struct{ Level string } `json:"defaultConfiguration"`
		Properties map[string]any         `json:"properties"`
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []rule `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string         `json:"ruleId"`
				Level     string         `json:"level"`
				Message   text           `json:"message"`
				Props     map[string]any `json:"properties"`
				Locations []struct {
					Phys struct {
						Artifact struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("SARIF: %v", err)
	}
	var out []Lead
	for _, run := range doc.Runs {
		byID := map[string]rule{}
		for _, r := range run.Tool.Driver.Rules {
			byID[r.ID] = r
		}
		for _, res := range run.Results {
			r := byID[res.RuleID]
			l := Lead{ID: cleanID(res.RuleID, 120)}
			l.Name = clean(r.Short.Text, 200)
			if l.Name == "" {
				l.Name = clean(firstLine(res.Message.Text), 200)
			}
			sev := ""
			for _, p := range []map[string]any{res.Props, r.Properties} {
				if v, ok := p["security-severity"]; ok && sev == "" {
					f, err := strconv.ParseFloat(fmt.Sprint(v), 64)
					if err == nil {
						sev = sevFromScore(f)
					}
				}
			}
			if sev == "" {
				lv := res.Level
				if lv == "" {
					lv = r.Default.Level
				}
				sev = sevFromLevel(lv)
			}
			l.Severity = sev
			for _, p := range []map[string]any{res.Props, r.Properties} { // tags such as "CWE-89: SQL Injection"
				if l.CWE == "" {
					l.CWE = cweOf(p["cwe"], false)
				}
				if l.CWE == "" {
					l.CWE = cweOf(p["tags"], false)
				}
			}
			if len(res.Locations) > 0 {
				p := res.Locations[0].Phys
				l.Where = clean(srcPath(p.Artifact.URI), 300)
				if p.Region.StartLine > 0 {
					l.Where += ":" + strconv.Itoa(p.Region.StartLine)
				}
			}
			// structured "Package / Installed Version / Fixed Version" lines (dependency scanners)
			pkg, inst, fixed := field(res.Message.Text, "Package"), field(res.Message.Text, "Installed Version"),
				field(res.Message.Text, "Fixed Version")
			if pkg != "" && inst != "" {
				l.Name = clean(l.Name+" ("+pkg+" "+inst+")", 240)
			}
			if fixed != "" {
				l.Fix = clean("upgrade "+pkg+" to "+fixed, 200)
			}
			if strings.HasPrefix(r.HelpURI, "https://") {
				l.Ref = clean(r.HelpURI, 250)
			}
			out = append(out, l)
		}
	}
	return out, nil
}

// srcPath turns a scanner's path for a file under the read-only mount into the company's own path.
func srcPath(u string) string {
	u = strings.TrimPrefix(u, "file://")
	for strings.HasPrefix(u, "../") {
		u = u[3:]
	}
	u = strings.TrimPrefix(u, "/")
	return strings.TrimPrefix(u, "src/")
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// field reads "Name: value" from a scanner's message.
func field(msg, name string) string {
	for _, ln := range strings.Split(msg, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(ln), name+":"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func parseNuclei(raw []byte) ([]Lead, error) {
	var out []Lead
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var r struct {
			Template string `json:"template-id"`
			Matcher  string `json:"matcher-name"`
			Matched  string `json:"matched-at"`
			Path     string `json:"path"`
			URL      string `json:"url"`
			Fuzz     bool   `json:"is_fuzzing_result"`
			FMethod  string `json:"fuzzing_method"`
			FParam   string `json:"fuzzing_parameter"`
			FPlace   string `json:"fuzzing_position"`
			Info     struct {
				Name        string   `json:"name"`
				Severity    string   `json:"severity"`
				Remediation string   `json:"remediation"`
				Reference   any      `json:"reference"`
				Tags        []string `json:"tags"`
			} `json:"info"`
		}
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, fmt.Errorf("nuclei line %d: %v", n, err)
		}
		name := r.Info.Name
		if r.Matcher != "" {
			name += " (" + r.Matcher + ")"
		}
		sev := strings.ToLower(r.Info.Severity)
		switch sev {
		case "critical", "high", "medium", "low", "info":
		default:
			sev = "info"
		}
		l := Lead{ID: cleanID(r.Template, 120), Name: clean(name, 200), Severity: sev,
			Where: clean(r.Matched, 300), Fix: clean(r.Info.Remediation, 300)}
		l.Kind, l.Method, l.Path, l.Param = kindFromTags(r.Info.Tags, r.Matched)
		if r.Fuzz && r.FParam != "" { // a DAST result names the request and the field it attacked
			m := strings.ToUpper(r.FMethod)
			at := r.URL // the request as crawled, not as attacked: one hole, one place, whatever payload hit it
			if at == "" {
				at = r.Matched
			}
			l.Where = clean(strings.TrimSpace(m+" "+at)+" ("+r.FParam+")", 300)
			if l.Kind = kindOfTags(r.Info.Tags); l.Kind != "" && ((r.FPlace == "query" && m == "GET") || (r.FPlace == "body" && m == "POST")) {
				l.Method, l.Param = m, r.FParam
				if l.Path = r.Path; l.Path == "" {
					if u, err := url.Parse(r.Matched); err == nil {
						l.Path = u.Path
					}
				}
			} else {
				l.Kind, l.Method, l.Path, l.Param = "", "", "", ""
			}
		}
		out = append(out, l)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("nuclei: %v", err)
	}
	return out, nil
}

// nuclei tags the mirror can prove, and the query parameter the template attacked.
var tagKind = map[string]string{"lfi": "file", "traversal": "file", "sqli": "sql", "xss": "xss", "rce": "exec",
	"cmdi": "exec", "command-injection": "exec", "redirect": "redirect", "open-redirect": "redirect"}

// kindOfTags is the kind of hole a nuclei template's tags name ("" when the mirror cannot prove it).
func kindOfTags(tags []string) string {
	for _, t := range tags {
		if k := tagKind[strings.ToLower(t)]; k != "" {
			return k
		}
	}
	return ""
}

func kindFromTags(tags []string, matched string) (kind, method, path, param string) {
	kind = kindOfTags(tags)
	u, err := url.Parse(matched)
	if kind == "" || err != nil {
		return "", "", "", ""
	}
	keys := make([]string, 0, len(u.Query()))
	for k := range u.Query() {
		keys = append(keys, k)
	}
	if len(keys) != 1 { // the attacked parameter is known only when the URL has exactly one
		return "", "", "", ""
	}
	return kind, "GET", u.Path, keys[0]
}

// ZAP plugin ids the mirror can prove.
var zapKind = map[string]string{"40018": "sql", "40019": "sql", "40020": "sql", "40021": "sql", "40022": "sql",
	"40024": "sql", "40027": "sql", "40012": "xss", "40014": "xss", "40026": "xss", "6": "file", "90020": "exec",
	"20019": "redirect"}

func parseZAP(raw []byte) ([]Lead, error) {
	var doc struct {
		Site []struct {
			Alerts []struct {
				PluginID   string `json:"pluginid"`
				Name       string `json:"name"`
				Risk       string `json:"riskcode"`
				Confidence string `json:"confidence"`
				Solution   string `json:"solution"`
				CWE        string `json:"cweid"`
				Instances  []struct {
					URI    string `json:"uri"`
					Method string `json:"method"`
					Param  string `json:"param"`
				} `json:"instances"`
			} `json:"alerts"`
		} `json:"site"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("ZAP: %v", err)
	}
	risk := map[string]string{"3": "high", "2": "medium", "1": "low", "0": "info"}
	var out []Lead
	for _, s := range doc.Site {
		for _, a := range s.Alerts {
			if a.Confidence == "0" { // ZAP marked it a false positive
				continue
			}
			sev, ok := risk[a.Risk]
			if !ok {
				sev = "info"
			}
			id := "zap-" + a.PluginID
			if a.CWE != "" && a.CWE != "-1" && a.CWE != "0" {
				id += " CWE-" + a.CWE
			}
			where := ""
			if len(a.Instances) > 0 {
				in := a.Instances[0]
				where = strings.TrimSpace(in.Method + " " + in.URI)
				if in.Param != "" {
					where += " (" + in.Param + ")"
				}
			}
			l := Lead{ID: cleanID(id, 120), Name: clean(a.Name, 200), Severity: sev,
				Where: clean(where, 300), Fix: clean(a.Solution, 300), Count: max(len(a.Instances), 1),
				CWE: cweOf(a.CWE, true)}
			if k := zapKind[a.PluginID]; k != "" && len(a.Instances) > 0 && a.Instances[0].Param != "" {
				if u, err := url.Parse(a.Instances[0].URI); err == nil {
					l.Kind, l.Method, l.Path, l.Param = k, a.Instances[0].Method, u.Path, a.Instances[0].Param
				}
			}
			out = append(out, l)
		}
	}
	return out, nil
}

// Findings turns a scanner's leads into findings under the scanner's rule, most severe first.
func (s *Scanner) Findings(leads []Lead, where string) []rules.Finding {
	rank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	sort.SliceStable(leads, func(i, j int) bool { return rank[leads[i].Severity] < rank[leads[j].Severity] })
	var out []rules.Finding
	for _, l := range leads {
		res := l.Where
		if res == "" {
			res = where
		}
		if l.Count > 1 {
			res = fmt.Sprintf("%s (+%d more)", res, l.Count-1)
		}
		fix := s.Solution // the scanner's own fix for this lead wins; the catalog's is for leads that name none
		if l.Fix != "" {
			fix = l.Fix
		}
		if l.Ref != "" {
			fix += " (" + l.Ref + ")"
		}
		fix = clean(fix, 580)
		detail := "reported by " + s.Name + "; a lead until the mirror proves it"
		if l.Proven != "" {
			detail = clean(ProvenPrefix+l.Proven+" (reported by "+s.Name+")", 580)
		}
		out = append(out, rules.Finding{RuleID: s.Rule, Severity: l.Severity, Resource: clean(res, 580),
			Title: clean(s.Name+": "+l.ID+" "+l.Name, 580), Detail: detail, Solution: fix, Source: s.Name,
			CWE: l.CWE, Aliases: strings.Join(l.Aliases, ", ")})
	}
	return out
}

// wapiti's categories and what the mirror can prove of each.
var wapitiKind = map[string]string{"SQL Injection": "sql", "Blind SQL Injection": "sql",
	"Reflected Cross Site Scripting": "xss", "Stored Cross Site Scripting": "xss", "Path Traversal": "file",
	"Command execution": "exec", "Open Redirect": "redirect"}

func parseWapiti(raw []byte) ([]Lead, error) {
	var doc struct {
		Class map[string]struct {
			Sol string            `json:"sol"`
			Ref map[string]string `json:"ref"`
		} `json:"classifications"`
		Vulns map[string][]struct {
			Method string `json:"method"`
			Path   string `json:"path"`
			Info   string `json:"info"`
			Level  int    `json:"level"`
			Param  string `json:"parameter"`
			Module string `json:"module"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("wapiti: %v", err)
	}
	level := map[int]string{4: "critical", 3: "high", 2: "medium", 1: "low"}
	names := make([]string, 0, len(doc.Vulns))
	for n := range doc.Vulns {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []Lead
	for _, n := range names {
		for _, v := range doc.Vulns[n] {
			sev, ok := level[v.Level]
			if !ok {
				sev = "info"
			}
			where := strings.TrimSpace(v.Method + " " + v.Path)
			if v.Param != "" {
				where += " (" + v.Param + ")"
			}
			l := Lead{ID: cleanID("wapiti-"+v.Module, 120), Name: clean(n+": "+v.Info, 200), Severity: sev,
				Where: clean(where, 300), Fix: clean(doc.Class[n].Sol, 300), Kind: wapitiKind[n],
				Method: v.Method, Path: v.Path, Param: v.Param}
			out = append(out, l)
		}
	}
	return out, nil
}

func parseNikto(raw []byte) ([]Lead, error) {
	var doc []struct {
		Host  string `json:"host"`
		Port  string `json:"port"`
		Vulns []struct {
			ID     string `json:"id"`
			Ref    string `json:"references"`
			Method string `json:"method"`
			URL    string `json:"url"`
			Msg    string `json:"msg"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("nikto: %v", err)
	}
	var out []Lead
	for _, h := range doc {
		for _, v := range h.Vulns {
			l := Lead{ID: cleanID("nikto-"+v.ID, 120), Name: clean(v.Msg, 240), Severity: "low",
				Where: clean(strings.TrimSpace(v.Method+" "+v.URL), 300)}
			if strings.HasPrefix(v.Ref, "https://") {
				l.Ref = clean(v.Ref, 250)
			}
			out = append(out, l)
		}
	}
	return out, nil
}

var sqlTechniques = map[rune]string{'B': "boolean-based blind", 'E': "error-based", 'S': "stacked queries",
	'T': "time-based blind", 'U': "UNION query", 'Q': "inline query"}

// parseSqlmap reads sqlmap's --results-file: one row per injection point sqlmap confirmed with its own requests.
func parseSqlmap(raw []byte) ([]Lead, error) {
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil {
		return nil, fmt.Errorf("sqlmap: %v", err)
	}
	var out []Lead
	for i, r := range rows {
		if i == 0 || len(r) < 4 || r[2] == "" {
			continue // the header, or a target with no injection
		}
		var tech []string
		for _, c := range r[3] {
			if t := sqlTechniques[c]; t != "" {
				tech = append(tech, t)
			}
		}
		l := Lead{ID: "sqlmap-sqli", Name: clean("SQL injection confirmed by sqlmap ("+strings.Join(tech, ", ")+")", 240),
			Severity: "critical", Where: clean(r[1]+" "+r[0]+" ("+r[2]+")", 300), Kind: "sql", Method: r[1], Param: r[2],
			Fix: "Use parameterised queries (prepared statements) for this parameter; never build SQL from input."}
		if u, err := url.Parse(r[0]); err == nil {
			l.Path = u.Path
		}
		out = append(out, l)
	}
	return out, nil
}

func parseNmap(raw []byte) ([]Lead, error) {
	var doc struct {
		Hosts []struct {
			Addr []struct {
				Addr string `xml:"addr,attr"`
			} `xml:"address"`
			Names []struct {
				Name string `xml:"name,attr"`
			} `xml:"hostnames>hostname"`
			Ports []struct {
				Proto string `xml:"protocol,attr"`
				Port  string `xml:"portid,attr"`
				State struct {
					State string `xml:"state,attr"`
				} `xml:"state"`
				Service struct {
					Name    string `xml:"name,attr"`
					Product string `xml:"product,attr"`
					Version string `xml:"version,attr"`
				} `xml:"service"`
				Scripts []struct {
					ID     string `xml:"id,attr"`
					Output string `xml:"output,attr"`
				} `xml:"script"`
			} `xml:"ports>port"`
		} `xml:"host"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("nmap: %v", err)
	}
	var out []Lead
	for _, h := range doc.Hosts {
		host := ""
		if len(h.Names) > 0 {
			host = h.Names[0].Name
		} else if len(h.Addr) > 0 {
			host = h.Addr[0].Addr
		}
		for _, p := range h.Ports {
			if p.State.State != "open" {
				continue
			}
			where := clean(fmt.Sprintf("%s:%s/%s", host, p.Port, p.Proto), 120)
			svc := strings.TrimSpace(p.Service.Name + " " + p.Service.Product + " " + p.Service.Version)
			out = append(out, Lead{ID: "nmap-open-port", Name: clean("open port: "+svc, 200), Severity: "info", Where: where,
				Fix: "Close the port if the business does not use it; otherwise allow it only from the hosts that need it."})
			for _, sc := range p.Scripts {
				if !strings.Contains(sc.Output, "VULNERABLE") || strings.Contains(sc.Output, "NOT VULNERABLE") {
					continue
				}
				out = append(out, Lead{ID: cleanID("nmap-"+sc.ID, 120), Name: clean(firstLine(strings.TrimSpace(sc.Output)), 200),
					Severity: "high", Where: where, Fix: "Patch or reconfigure the service the script names."})
			}
		}
	}
	return out, nil
}
