package scanners

import (
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"
)

// Fuzz targets for every parser that reads untrusted bytes (scanner output is a tool's word, a crawler's word, a
// model's word: never trusted, never a panic). Seeds live in f.Add below and as corpus files in testdata/fuzz/<Target> beside this file.
// Invariant on success: leads stay inside the caps the parsers promise. Anything unparseable must error, not pass.

func checkFuzzLeads(tb testing.TB, leads []Lead) {
	tb.Helper()
	for _, l := range leads {
		if l.Count < 1 {
			tb.Fatalf("lead count %d < 1: %+v", l.Count, l)
		}
		if n := utf8.RuneCountInString(l.ID); n > 120 {
			tb.Fatalf("lead id %d runes over the 120 cap", n)
		}
		if n := utf8.RuneCountInString(l.Where); n > 300 {
			tb.Fatalf("lead where %d runes over the 300 cap", n)
		}
		if n := utf8.RuneCountInString(l.Fix); n > 580 {
			tb.Fatalf("lead fix %d runes over the 580 cap", n)
		}
	}
}

func fuzzFormat(f *testing.F, format string, valid, invalid []byte) {
	f.Helper()
	f.Add(valid)
	f.Add(invalid)
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > MaxParseBytes {
			if _, err := Parse(format, raw); err == nil {
				t.Fatalf("oversize %s output (%d bytes) accepted", format, len(raw))
			}
			return
		}
		leads, err := Parse(format, raw)
		if err == nil {
			checkFuzzLeads(t, leads)
		}
	})
}

func FuzzParseSARIF(f *testing.F) {
	fuzzFormat(f, SARIF,
		[]byte(`{"runs":[{"tool":{"driver":{"rules":[{"id":"CVE-2019-14234","shortDescription":{"text":"Django SQLi"},"properties":{"security-severity":"9.8"}}]}},"results":[{"ruleId":"CVE-2019-14234","level":"error","message":{"text":"Package: django\nInstalled Version: 2.2.0\nFixed Version: 2.2.4"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"requirements.txt"},"region":{"startLine":1}}}]}]}]}`),
		[]byte("{"))
}

func FuzzParseNuclei(f *testing.F) {
	fuzzFormat(f, Nuclei,
		[]byte("{\"template-id\":\"git-config\",\"info\":{\"name\":\"Git Config\",\"severity\":\"medium\",\"tags\":[\"file\"]},\"matched-at\":\"http://app/.git/config?name=x\"}\n"),
		[]byte("not json at all"))
}

func FuzzParseZAP(f *testing.F) {
	fuzzFormat(f, ZAP,
		[]byte(`{"site":[{"alerts":[{"pluginid":"40018","name":"SQL Injection","riskcode":"3","confidence":"3","solution":"Use prepared statements.","cweid":"89","instances":[{"uri":"http://app/?id=1","method":"GET","param":"id"}]}]}]}`),
		[]byte(`{"site":`))
}

func FuzzParseWapiti(f *testing.F) {
	fuzzFormat(f, Wapiti,
		[]byte(`{"classifications":{"SQL Injection":{"sol":"Use prepared statements.","ref":{}}},"vulnerabilities":{"SQL Injection":[{"method":"GET","path":"http://app/?id=1","info":"SQLi","level":4,"parameter":"id","module":"sql"}]}}`),
		[]byte(`[]`))
}

func FuzzParseNikto(f *testing.F) {
	fuzzFormat(f, Nikto,
		[]byte(`[{"host":"app","port":"80","vulnerabilities":[{"id":"9999","references":"https://example/adv","method":"GET","url":"http://app/","msg":"Server leak"}]}]`),
		[]byte(``))
}

func FuzzParseSqlmap(f *testing.F) {
	fuzzFormat(f, Sqlmap,
		[]byte("Place,Parameter,Type,Technique\nhttp://app/?id=1,GET,id,BT"),
		[]byte("a,b\nc,d,e,f"))
}

func FuzzParseNmap(f *testing.F) {
	fuzzFormat(f, Nmap,
		[]byte(`<nmaprun><host><address addr="10.0.0.1"/><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.24"/><script id="http-vuln" output="VULNERABLE: example"/></port></ports></host></nmaprun>`),
		[]byte(`<nmaprun><host>`))
}

func FuzzParseSwarm(f *testing.F) {
	fuzzFormat(f, SwarmJSON,
		[]byte(`{"findings":[{"title":"SQL injection in login","severity":"high","affected_components":["http://app/login?id=1"],"remediation":"Use prepared statements.","references":["https://owasp.org/sql"],"cwe":"CWE-89","reproduce":{"http_request":"GET /login?id=1 HTTP/1.1\nHost: app\n\n"}}]}`),
		[]byte(`{"findings":[{"title":`))
}

// The crawler's JSONL/text reader: whatever survives must be a request on the crawled app, GET or form POST.
func FuzzCrawlRequests(f *testing.F) {
	f.Add([]byte("http://app.example/search?q=x\n"))
	f.Add([]byte("{\"request\":{\"method\":\"POST\",\"endpoint\":\"http://app.example/login\",\"raw\":\"POST /login HTTP/1.1\\r\\nHost: app.example\\r\\n\\r\\nuser=a\"}}\n"))
	f.Add([]byte("{bad\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		base, err := url.Parse("https://app.example/")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range crawlRequests(raw, base) {
			if r.Method != "GET" && r.Method != "POST" {
				t.Fatalf("crawl request method %q is neither GET nor POST", r.Method)
			}
			u, err := url.Parse(r.Endpoint)
			if err != nil || !onApp(u, base) {
				t.Fatalf("crawl request %q is not on the crawled app", r.Endpoint)
			}
			if len(r.Endpoint) > 2048 {
				t.Fatalf("crawl endpoint %d bytes over the 2048 cap", len(r.Endpoint))
			}
		}
	})
}

// FuzzParseFields drives the YAML field-map reader (any JSON report a catalog entry maps) with one repo map over a
// nested list and one web map over JSON lines. Whatever the bytes, it must not panic and every lead stays inside the
// caps: a known level, at most MaxAliases aliases, a weakness only as CWE-n, and a proof kind only with a parameter.
func FuzzParseFields(f *testing.F) {
	repo := &FieldMap{Records: "report.items.*.vulns", ID: "id", Name: "title", Severity: "sev",
		Levels: map[string]string{"blocker": "critical"}, Score: "cvss", File: "path", Line: "line", CWE: "cwe",
		Aliases: "aliases", Fix: "fix", Ref: "ref"}
	web := &FieldMap{ID: "rule", Default: "medium", URL: "url", Method: "method", Param: "param", CWE: "cwe"}
	for _, m := range []*FieldMap{repo, web} {
		if err := m.check(map[*FieldMap]string{repo: Repo, web: Web}[m]); err != nil {
			f.Fatalf("seed field map refused: %v", err)
		}
	}
	f.Add([]byte(`{"report":{"items":[{"vulns":[{"id":"CVE-2024-1","title":"t","sev":"blocker","path":"a/b.go","line":3,"cwe":"79","aliases":["GHSA-aaaa-bbbb-cccc"],"ref":"https://x.example/a"}]}]}}`))
	f.Add([]byte("{\"rule\":\"r1\",\"url\":\"http://app/p?q=1\",\"method\":\"post\",\"param\":\"q\",\"cwe\":\"CWE-89\"}\n{\"rule\":\"r2\"}\n"))
	f.Add([]byte(`{"report":{"items":"not a list"}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, m := range []*FieldMap{repo, web} {
			leads, err := parseFields(m, raw)
			if err != nil {
				continue
			}
			checkFuzzLeads(t, leads)
			for _, l := range leads {
				if !sevSet[l.Severity] {
					t.Fatalf("lead severity %q is not a known level", l.Severity)
				}
				if len(l.Aliases) > MaxAliases {
					t.Fatalf("%d aliases over the %d cap", len(l.Aliases), MaxAliases)
				}
				if l.CWE != "" && !strings.HasPrefix(l.CWE, "CWE-") {
					t.Fatalf("weakness %q is not CWE-n", l.CWE)
				}
				if l.Kind != "" && l.Param == "" {
					t.Fatalf("proof kind %q with no parameter to replay", l.Kind)
				}
			}
		}
	})
}
