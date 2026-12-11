package scanners

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

// SwarmJSON is the JSON report an AI agent swarm writes (one finding per hole it claims, with the raw HTTP request
// that reproduces it). What it claims is a lead: the mirror proves it or it stays one.
const SwarmJSON = "swarm-json"

// cweKind is the kind of hole a CWE names, for the mirror to replay.
var cweKind = map[string]string{"CWE-89": "sql", "CWE-564": "sql", "CWE-79": "xss", "CWE-80": "xss", "CWE-22": "file",
	"CWE-23": "file", "CWE-36": "file", "CWE-98": "file", "CWE-78": "exec", "CWE-77": "exec", "CWE-601": "redirect"}

// titleKind guesses the kind from the claim's title when it names no CWE.
var titleKind = []struct {
	re   *regexp.Regexp
	kind string
}{
	{regexp.MustCompile(`(?i)sql\s*injection|sqli`), "sql"},
	{regexp.MustCompile(`(?i)cross[- ]site scripting|\bxss\b`), "xss"},
	{regexp.MustCompile(`(?i)path traversal|directory traversal|local file inclusion|\blfi\b`), "file"},
	{regexp.MustCompile(`(?i)command injection|os command|remote code execution|\brce\b`), "exec"},
	{regexp.MustCompile(`(?i)open redirect`), "redirect"},
}

func parseSwarm(raw []byte) ([]Lead, error) {
	var rep struct {
		Findings []struct {
			Title       string   `json:"title"`
			Severity    string   `json:"severity"`
			Description string   `json:"description"`
			Affected    []string `json:"affected_components"`
			Remediation string   `json:"remediation"`
			References  []string `json:"references"`
			CWE         string   `json:"cwe"`
			Reproduce   *struct {
				HTTPRequest string `json:"http_request"`
			} `json:"reproduce"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, err
	}
	var out []Lead
	for _, f := range rep.Findings {
		l := Lead{ID: clean(f.Title, 120), Name: clean(f.Title, 200), Severity: strings.ToLower(f.Severity),
			Fix: clean(f.Remediation, 400), Count: 1}
		for _, r := range f.References {
			if strings.HasPrefix(r, "https://") {
				l.Ref = clean(r, 300)
				break
			}
		}
		for _, a := range f.Affected {
			if a != "" {
				l.Where = clean(a, 300)
				break
			}
		}
		l.Kind = cweKind[strings.ToUpper(strings.TrimSpace(f.CWE))]
		if l.Kind == "" {
			for _, t := range titleKind {
				if t.re.MatchString(f.Title) {
					l.Kind = t.kind
					break
				}
			}
		}
		raw := ""
		if f.Reproduce != nil {
			raw = f.Reproduce.HTTPRequest
		}
		l.Method, l.Path, l.Param = replayFrom(raw, l.Where)
		if l.Param == "" {
			l.Kind = "" // no single field to replay: it stays a lead
		}
		out = append(out, l)
	}
	return out, nil
}

// replayFrom finds the request and the one field a claim attacked: from its raw HTTP request when it gave one (the
// query of a GET, the form body of a POST), else from the address it named. With more than one field it cannot
// tell which: none.
func replayFrom(raw, where string) (method, path, param string) {
	pick := func(q url.Values) string {
		if len(q) != 1 {
			return ""
		}
		for k := range q {
			return k
		}
		return ""
	}
	if raw = strings.ReplaceAll(raw, "\r\n", "\n"); raw != "" {
		head, body, _ := strings.Cut(raw, "\n\n")
		line, _, _ := strings.Cut(head, "\n")
		f := strings.Fields(line)
		if len(f) >= 2 {
			u, err := url.Parse(f[1])
			if err == nil {
				switch strings.ToUpper(f[0]) {
				case "GET":
					return "GET", u.Path, pick(u.Query())
				case "POST":
					if q, err := url.ParseQuery(strings.TrimSpace(body)); err == nil {
						return "POST", u.Path, pick(q)
					}
				}
			}
		}
	}
	if u, err := url.Parse(where); err == nil && u.Path != "" {
		return "GET", u.Path, pick(u.Query())
	}
	return "", "", ""
}
