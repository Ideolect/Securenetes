package scanners

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os/exec"
	"strings"
	"time"
)

// ProvenPrefix starts the detail of a finding the mirror proved.
const ProvenPrefix = "proven on the mirror: "

// Images the prover uses (pinned).
const (
	ProofCurl   = "curlimages/curl:8.11.1@sha256:c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69"
	ProofSqlmap = "googlesky/sqlmap:latest@sha256:506277475433bbe5416c0e482eb4722ad35b24d236eae721c4d26d6fe3dd9a53"
)

// Prover turns a web lead into a proven bug or leaves it a lead. It never trusts the scanner's own payload or
// verdict: it attacks the same parameter again with Securenetes's own payloads and checks an oracle the scanner never
// saw. File and command leads must print a canary planted in the app's mirror container; XSS must come back as
// unescaped markup with a fresh marker; a redirect must send the browser to a host that exists nowhere; SQL must run
// Securenetes's own query and return its answer. Everything runs on the mirror's internal network.
type Prover struct {
	Docker     []string
	Net        string
	Canary     string // the value planted in each app's container
	CanaryPath string // where it is planted, e.g. /etc/sn-canary
	Sqlmap     string // pinned sqlmap image ("" proves no SQL lead)
}

func token() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// curlAll fetches each URL from inside the mirror (one container for all) and returns each raw response.
func (p *Prover) curlAll(ctx context.Context, urls []string) map[string]string {
	script := `for u in "$@"; do printf '\n=====SN-BEGIN %s\n' "$u"; curl -s -i --max-time 8 --max-filesize 1048576 "$u"; done`
	args := append([]string{"run", "--rm", "--network", p.Net, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--entrypoint", "sh", ProofCurl, "-c", script, "sn"}, urls...)
	cctx, cancel := context.WithTimeout(ctx, time.Duration(10*len(urls)+30)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, p.Docker[0], append(p.Docker[1:], args...)...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.WaitDelay = 5 * time.Second
	_ = cmd.Run()
	res := map[string]string{}
	for _, part := range strings.Split(out.String(), "\n=====SN-BEGIN ")[1:] {
		u, body, _ := strings.Cut(part, "\n")
		res[u] = body
	}
	return res
}

// with sets one query parameter of an app URL.
func with(base, path, param, value string) string {
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	if path != "" {
		u.Path = path
	}
	q := url.Values{}
	q.Set(param, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// Prove tries to prove one web lead on the app at base. It returns the evidence, or "" when the lead stays a lead.
func (p *Prover) Prove(ctx context.Context, base string, l Lead) string {
	if l.Param == "" || (l.Method != "" && l.Method != "GET") {
		return "" // only GET query parameters are replayed for now
	}
	path := l.Path
	if l.Kind == "sql" && path == "" {
		return ""
	}
	var urls []string
	switch l.Kind {
	case "file":
		target := strings.TrimPrefix(p.CanaryPath, "/")
		urls = append(urls, with(base, path, l.Param, p.CanaryPath))
		for k := 1; k <= 12; k++ {
			urls = append(urls, with(base, path, l.Param, strings.Repeat("../", k)+target))
		}
		for _, u := range p.found(ctx, urls, func(body string) bool { return strings.Contains(body, p.Canary) }) {
			return "read the planted canary file through " + l.Param + " (" + u + ")"
		}
	case "exec":
		cmd := "cat " + p.CanaryPath
		for _, v := range []string{";" + cmd, "|" + cmd, "&&" + cmd, "$(" + cmd + ")", "`" + cmd + "`", "\n" + cmd} {
			urls = append(urls, with(base, path, l.Param, "x"+v))
		}
		for _, u := range p.found(ctx, urls, func(body string) bool { return strings.Contains(body, p.Canary) }) {
			return "ran a command that printed the planted canary through " + l.Param + " (" + u + ")"
		}
	case "xss":
		mark := "sn-xss-" + token()
		urls = append(urls, with(base, path, l.Param, `"><`+mark+`>`), with(base, path, l.Param, "<"+mark+">"))
		for _, u := range p.found(ctx, urls, func(body string) bool {
			head, rest, _ := strings.Cut(body, "\r\n\r\n")
			return strings.Contains(strings.ToLower(head), "text/html") && strings.Contains(rest, "<"+mark+">")
		}) {
			return "the page returned Securenetes's marker as live markup through " + l.Param + " (" + u + ")"
		}
	case "redirect":
		host := "sn-redirect-" + token() + ".invalid"
		urls = append(urls, with(base, path, l.Param, "https://"+host+"/"), with(base, path, l.Param, "//"+host+"/"))
		for _, u := range p.found(ctx, urls, func(body string) bool {
			for _, ln := range strings.Split(body, "\r\n") {
				if k, v, ok := strings.Cut(ln, ":"); ok && strings.EqualFold(k, "location") {
					if lu, err := url.Parse(strings.TrimSpace(v)); err == nil && lu.Hostname() == host {
						return true
					}
				}
			}
			return false
		}) {
			return "the app sent the browser to a host that exists nowhere through " + l.Param + " (" + u + ")"
		}
	case "sql":
		return p.proveSQL(ctx, with(base, path, l.Param, "1"), l.Param)
	}
	return ""
}

// found returns the URLs whose response passes the oracle.
func (p *Prover) found(ctx context.Context, urls []string, ok func(string) bool) []string {
	var hit []string
	res := p.curlAll(ctx, urls)
	for _, u := range urls {
		if ok(res[u]) {
			hit = append(hit, u)
		}
	}
	return hit
}

// proveSQL has sqlmap run Securenetes's own query through the parameter: the answer can only come back if the
// database ran it.
func (p *Prover) proveSQL(ctx context.Context, u, param string) string {
	if p.Sqlmap == "" {
		return ""
	}
	want := "sncanary" + token()
	args := []string{"run", "--rm", "--network", p.Net, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		p.Sqlmap, "-u", u, "-p", param, "--batch", "--disable-coloring", "--flush-session",
		"--sql-query", "SELECT '" + want + "'"}
	cctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cctx, p.Docker[0], append(p.Docker[1:], args...)...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.WaitDelay = 5 * time.Second
	_ = cmd.Run()
	for _, ln := range strings.Split(out.String(), "\n") {
		// sqlmap prints the query's answer as: SELECT '...': 'answer' (the literal alone also appears in the query echo)
		if strings.Contains(ln, ": '"+want+"'") {
			return fmt.Sprintf("the database ran Securenetes's own query through %s and returned its answer", param)
		}
	}
	return ""
}
