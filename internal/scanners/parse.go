package scanners

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"html"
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

// Parse reads one scanner output. src is where the files were mounted, so paths read as the company's own.
func Parse(format string, raw []byte) ([]Lead, error) {
	var leads []Lead
	var err error
	switch format {
	case SARIF:
		leads, err = parseSARIF(raw)
	case Nuclei:
		leads, err = parseNuclei(raw)
	case ZAP:
		leads, err = parseZAP(raw)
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
			Info     struct {
				Name        string `json:"name"`
				Severity    string `json:"severity"`
				Remediation string `json:"remediation"`
				Reference   any    `json:"reference"`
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
		out = append(out, Lead{ID: cleanID(r.Template, 120), Name: clean(name, 200), Severity: sev,
			Where: clean(r.Matched, 300), Fix: clean(r.Info.Remediation, 300)})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("nuclei: %v", err)
	}
	return out, nil
}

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
			out = append(out, Lead{ID: cleanID(id, 120), Name: clean(a.Name, 200), Severity: sev,
				Where: clean(where, 300), Fix: clean(a.Solution, 300), Count: max(len(a.Instances), 1)})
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
		out = append(out, rules.Finding{RuleID: s.Rule, Severity: l.Severity, Resource: clean(res, 580),
			Title:  clean(s.Name+": "+l.ID+" "+l.Name, 580),
			Detail: "reported by " + s.Name + "; a lead until the mirror proves it", Solution: fix, Source: s.Name})
	}
	return out
}
