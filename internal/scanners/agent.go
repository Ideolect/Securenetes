package scanners

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// An AI agent is a scanner that thinks with a model: its hands stay in the mirror (the same isolated network as every
// web scanner), and the only way out is Securenetes's egress proxy, which lets it reach its model's address and
// nothing else. What it claims is a lead like any scanner's: a hole counts only when Securenetes's own attack proves
// it on the mirror.

// Build is an image Securenetes builds itself, from one pinned commit of the tool's own repository, for a tool that
// publishes no image to pull. The image is built once and kept.
type Build struct {
	Git        string `yaml:"git"`
	Commit     string `yaml:"commit"` // the full 40-character commit: a tag or a branch can move
	Dockerfile string `yaml:"dockerfile"`
}

// ModelOption is one way an agent can reach a model; the first whose key is set on this machine is used.
type ModelOption struct {
	When   string            `yaml:"when"`   // the variable that must be set here (ANTHROPIC_API_KEY, SN_AGENT_OLLAMA...)
	Env    map[string]string `yaml:"env"`    // the agent's variable -> this machine's variable (values never in a catalog)
	Set    map[string]string `yaml:"set"`    // the agent's variable -> a fixed value or a default env overrides when set
	Args   []string          `yaml:"args"`   // put where {model} stands in the scanner's args
	Egress []string          `yaml:"egress"` // host:port the agent may reach, and nothing else
	// Files are small config files the agent reads (container path -> content), for a setting it takes from no
	// variable. Never a secret: keys travel only through env.
	Files map[string]string `yaml:"files"`
}

// EgressProxy is the pinned proxy that is an agent's only way out of the mirror.
const EgressProxy = "ubuntu/squid:6.6-24.04_edge@sha256:d9c34c5ab74c6dd41cf1070d9b4221aac072e67e983527ca2d41512958f77506"

var (
	commitRe = regexp.MustCompile(`^[a-f0-9]{40}$`)
	envRe    = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)
	hostRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	setRe    = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]{0,200}$`)
	secretRe = regexp.MustCompile(`(?i)(api_?key|token|secret|passw)\w*\s*[:=]`)
)

// Agent reports whether the scanner is an AI agent (it needs a model).
func (s *Scanner) Agent() bool { return len(s.Model) > 0 }

// checkAgent refuses an agent entry that could reach anything but its model or carry a secret in the catalog.
func (s *Scanner) checkAgent() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("scanner %q: "+format, append([]any{s.Name}, a...)...)
	}
	if b := s.Build; b != nil {
		if !strings.HasPrefix(b.Git, "https://") || !commitRe.MatchString(b.Commit) || strings.Contains(b.Dockerfile, "..") ||
			strings.HasPrefix(b.Dockerfile, "/") {
			return bad("build needs an https git url, a full 40-character commit and a Dockerfile inside the repository")
		}
		if s.Image != "" {
			return bad("an image is either pulled (image) or built (build), not both")
		}
	}
	if !s.Agent() {
		return nil
	}
	if s.Target != Web {
		return bad("an AI agent attacks an app in the mirror: its target is web")
	}
	usesModel := false
	for _, a := range s.Args {
		usesModel = usesModel || a == "{model}"
	}
	for i, m := range s.Model {
		if !envRe.MatchString(m.When) {
			return bad("model option %d: when must name a variable", i+1)
		}
		for k, v := range m.Env {
			if !envRe.MatchString(k) || !envRe.MatchString(v) {
				return bad("model option %d: env maps a variable name to a variable name", i+1)
			}
		}
		for k, v := range m.Set {
			if !envRe.MatchString(k) || !setRe.MatchString(v) {
				return bad("model option %d: set holds a variable name and a plain value", i+1)
			}
			if strings.Contains(strings.ToUpper(k), "KEY") || strings.Contains(strings.ToUpper(k), "TOKEN") {
				return bad("model option %d: a key or token is never written in a catalog; map it with env", i+1)
			}
		}
		if len(m.Egress) == 0 {
			return bad("model option %d: name the model's address in egress", i+1)
		}
		for _, e := range m.Egress {
			h, p, err := net.SplitHostPort(e)
			if n, perr := strconv.Atoi(p); err != nil || perr != nil || n < 1 || n > 65535 || !hostRe.MatchString(h) {
				return bad("model option %d: egress %q is not host:port", i+1, e)
			}
		}
		for _, a := range m.Args {
			if holderRe.MatchString(a) {
				return bad("model option %d: its args are plain values", i+1)
			}
		}
		for path, body := range m.Files {
			if !strings.HasPrefix(path, "/") || strings.Contains(path, "..") || len(body) > 4096 {
				return bad("model option %d: a file is an absolute path inside the container and a short text", i+1)
			}
			if secretRe.MatchString(body) {
				return bad("model option %d: no secret is ever written in a catalog; map it with env", i+1)
			}
		}
		if len(m.Args) > 0 && !usesModel {
			return bad("model option %d has args but the scanner's args have no {model}", i+1)
		}
	}
	return nil
}

// errSkip is a scanner that does not run here for a reason that is not a failure (no model key on this machine).
type errSkip struct{ why string }

func (e errSkip) Error() string { return e.why }

// pickModel is the first way to reach a model this machine has a key for.
func (s *Scanner) pickModel() (*ModelOption, error) {
	var want []string
	for i := range s.Model {
		m := &s.Model[i]
		if strings.TrimSpace(os.Getenv(m.When)) != "" {
			return m, nil
		}
		want = append(want, m.When)
	}
	return nil, errSkip{"an AI agent: it needs a model, and none is set here (set one of " + strings.Join(want, ", ") +
		"; the key stays in this machine's environment)"}
}

// imageOf is the image to run: pulled as pinned, or built once from the pinned commit.
func (p *Plan) imageOf(ctx context.Context, s *Scanner) (string, error) {
	if s.Build == nil {
		return s.Image, nil
	}
	tag := "securenetes-build/" + s.Name + ":" + s.Build.Commit[:12]
	if exec.CommandContext(ctx, p.Docker[0], append(p.Docker[1:], "image", "inspect", tag)...).Run() == nil {
		return tag, nil
	}
	src, err := fetchCommit(ctx, p.Cache, s.Build.Git, s.Build.Commit)
	if err != nil {
		return "", err
	}
	df := s.Build.Dockerfile
	if df == "" {
		df = "Dockerfile"
	}
	bctx, cancel := context.WithTimeout(ctx, 90*time.Minute)
	defer cancel()
	fmt.Fprintf(p.Log, "%s: building %s from %s at %s, once (it publishes no image)\n", p.Mode, s.Name, s.Build.Git, s.Build.Commit[:12])
	args := []string{"build", "--pull", "-t", tag, "-f", filepath.Join(src, df)}
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy"} {
		if os.Getenv(k) != "" {
			args = append(args, "--build-arg", k) // a company behind its own proxy builds through it
		}
	}
	cmd := exec.CommandContext(bctx, p.Docker[0], append(p.Docker[1:], append(args, src)...)...)
	tail := &lastBytes{max: 64 << 10}
	cmd.Stdout, cmd.Stderr = tail, tail
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("could not build %s at %s: %v: %s", s.Name, s.Build.Commit[:12], err, clean(why(tail.String(), 300), 320))
	}
	return tag, nil
}

// fetchCommit gets one commit of a repository into the cache (no history, no hooks, no prompts) and reuses it.
func fetchCommit(ctx context.Context, cache, git, commit string) (string, error) {
	if cache == "" {
		return "", errors.New("no cache folder for scanner builds")
	}
	key := strings.NewReplacer("https://", "", "/", "_", ":", "_").Replace(git) + "@" + commit
	dir := filepath.Join(cache, "builds", key)
	if st, err := os.Stat(filepath.Join(dir, ".sn-complete")); err == nil && !st.IsDir() {
		return dir, nil
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dir), ".fetch-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	repo := filepath.Join(tmp, "repo")
	cctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	for _, step := range [][]string{
		{"init", "--quiet", repo},
		{"-C", repo, "-c", "core.hooksPath=/dev/null", "fetch", "--quiet", "--depth", "1", git, commit},
		{"-C", repo, "-c", "core.hooksPath=/dev/null", "-c", "advice.detachedHead=false", "checkout", "--quiet", "FETCH_HEAD"},
	} {
		cmd := exec.CommandContext(cctx, "git", step...)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1")
		var errb bytes.Buffer
		cmd.Stderr = &errb
		if err := cmd.Run(); err != nil {
			return "", fmt.Errorf("could not fetch %s at %s: %s", git, commit[:12], clean(errb.String(), 200))
		}
	}
	// the commit itself is checked, not trusted: what was fetched must be what the catalog pinned
	head, err := exec.CommandContext(cctx, "git", "-C", repo, "rev-parse", "HEAD").Output()
	if err != nil || strings.TrimSpace(string(head)) != commit {
		return "", fmt.Errorf("%s: fetched %q, not the pinned commit %s", git, strings.TrimSpace(string(head)), commit)
	}
	if err := os.WriteFile(filepath.Join(repo, ".sn-complete"), []byte(commit+"\n"), 0o644); err != nil {
		return "", err
	}
	_ = os.RemoveAll(dir)
	if err := os.Rename(repo, dir); err != nil {
		return "", err
	}
	return dir, nil
}

// egress is a running proxy: the agent's only way out of the mirror.
type egress struct {
	name, alias string
	docker      []string
}

// squidConf allows exactly the given host:port pairs and refuses everything else. parent, when set
// (SN_EGRESS_PARENT=host:port), is a company proxy the allowed requests must go through.
func squidConf(allow []string, parent string) string {
	var b strings.Builder
	b.WriteString("# Securenetes egress: an AI agent in the mirror may reach its model, and nothing else.\n" +
		"http_port 3128\npid_filename none\ncache deny all\ncache_log /dev/null\naccess_log /tmp/access.log squid\n" +
		"logfile_rotate 0\nvia off\nforwarded_for delete\n")
	if parent != "" {
		h, p, _ := net.SplitHostPort(parent)
		fmt.Fprintf(&b, "cache_peer %s parent %s 0 no-query default\nnever_direct allow all\n", h, p)
	}
	sort.Strings(allow)
	for i, a := range allow {
		h, p, _ := net.SplitHostPort(a)
		fmt.Fprintf(&b, "acl sn_dst_%d dstdomain %s\nacl sn_port_%d port %s\nhttp_access allow sn_dst_%d sn_port_%d\n", i, h, i, p, i, i)
	}
	b.WriteString("http_access deny all\n")
	return b.String()
}

// startEgress runs the proxy on the mirror's network (as alias) and on the outside one, allowing only allow.
func (p *Plan) startEgress(ctx context.Context, work string, allow []string) (*egress, error) {
	parent := strings.TrimSpace(os.Getenv("SN_EGRESS_PARENT"))
	if parent != "" {
		if h, port, err := net.SplitHostPort(parent); err != nil || h == "" || port == "" {
			return nil, fmt.Errorf("SN_EGRESS_PARENT %q is not host:port", parent)
		}
	}
	conf := filepath.Join(work, "squid.conf")
	if err := os.WriteFile(conf, []byte(squidConf(allow, parent)), 0o644); err != nil {
		return nil, err
	}
	e := &egress{name: randName(), alias: "sn-egress-" + randName()[len("sn-"):], docker: p.Docker}
	run := []string{"run", "-d", "--name", e.name, "--label", "securenetes.io/scan=1", "--add-host", "host.docker.internal:host-gateway",
		"--cap-drop", "ALL", "--cap-add", "SETUID", "--cap-add", "SETGID", "--security-opt", "no-new-privileges",
		"--pids-limit", "256", "--memory", "256m", "-v", conf + ":/etc/squid/squid.conf:ro", EgressProxy}
	if out, err := exec.CommandContext(ctx, p.Docker[0], append(p.Docker[1:], run...)...).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("the egress proxy did not start: %s", clean(string(out), 200))
	}
	if out, err := exec.CommandContext(ctx, p.Docker[0], append(p.Docker[1:], "network", "connect", "--alias", e.alias,
		p.Net, e.name)...).CombinedOutput(); err != nil {
		e.stop()
		return nil, fmt.Errorf("the egress proxy could not join the mirror: %s", clean(string(out), 200))
	}
	for i := 0; i < 20; i++ { // squid takes a moment to listen
		out, _ := exec.CommandContext(ctx, p.Docker[0], append(p.Docker[1:], "exec", "-u", "proxy", e.name, "sh", "-c",
			"cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | grep -c ':0C38 '")...).Output()
		if n, _ := strconv.Atoi(strings.TrimSpace(string(out))); n > 0 {
			return e, nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	e.stop()
	return nil, errors.New("the egress proxy did not listen within 10 seconds")
}

func (e *egress) stop() {
	_ = exec.Command(e.docker[0], append(e.docker[1:], "rm", "-f", e.name)...).Run()
}

// report says where the agent went: each address it reached, and how many requests the proxy refused.
func (e *egress) report() string {
	out, err := exec.Command(e.docker[0], append(e.docker[1:], "exec", "-u", "proxy", e.name, "cat", "/tmp/access.log")...).Output()
	if err != nil {
		return "egress log unreadable"
	}
	return egressSummary(string(out))
}

// egressSummary reads squid's access log: allowed requests by address, and the refused ones.
func egressSummary(log string) string {
	reached, refused := map[string]int{}, map[string]int{}
	for _, ln := range strings.Split(log, "\n") {
		f := strings.Fields(ln)
		if len(f) < 7 {
			continue
		}
		to := f[6]
		if u := strings.Index(to, "://"); u >= 0 {
			to = to[u+3:]
		}
		to, _, _ = strings.Cut(to, "/")
		if strings.Contains(f[3], "DENIED") {
			refused[to]++
		} else {
			reached[to]++
		}
	}
	list := func(m map[string]int) string {
		var k []string
		for h, n := range m {
			k = append(k, fmt.Sprintf("%s (%d)", clean(h, 80), n))
		}
		sort.Strings(k)
		return strings.Join(k, ", ")
	}
	var s string
	if len(reached) > 0 {
		s = "reached only " + list(reached)
	} else {
		s = "reached nothing outside the mirror"
	}
	if len(refused) > 0 {
		s += "; refused: " + list(refused)
	}
	return s
}

// agentArgs is what an agent needs on its docker command line (variable names only: the values go to docker's own
// environment, never on a command line) and the environment those values come from.
func agentArgs(m *ModelOption, proxy string, apps []App, work string) (args, env []string, err error) {
	noProxy := []string{"localhost", "127.0.0.1"}
	for _, a := range apps {
		if h := hostOf(a.URL); h != "" {
			noProxy = append(noProxy, h)
		}
	}
	set := map[string]string{"HTTPS_PROXY": proxy, "HTTP_PROXY": proxy, "https_proxy": proxy, "http_proxy": proxy,
		"NO_PROXY": strings.Join(noProxy, ","), "no_proxy": strings.Join(noProxy, ",")}
	for k, v := range m.Set {
		if src, ok := m.Env[k]; ok && os.Getenv(src) != "" {
			continue // the machine's own value (SN_AGENT_MODEL) wins over the catalog's default
		}
		set[k] = v
	}
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		args = append(args, "-e", k+"="+set[k])
	}
	ks := make([]string, 0, len(m.Env))
	for k := range m.Env {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		v := os.Getenv(m.Env[k])
		if v == "" {
			continue // nothing set here: the catalog's default (or the agent's own) stands
		}
		args = append(args, "-e", k)
		env = append(env, k+"="+v)
	}
	paths := make([]string, 0, len(m.Files))
	for p := range m.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for i, p := range paths {
		f := filepath.Join(work, fmt.Sprintf("agent-file-%d", i))
		if err := os.WriteFile(f, []byte(m.Files[p]), 0o644); err != nil {
			return nil, nil, err
		}
		args = append(args, "-v", f+":"+p+":ro")
	}
	return args, env, nil
}

func hostOf(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	u, _, _ = strings.Cut(u, "/")
	if h, _, err := net.SplitHostPort(u); err == nil {
		return h
	}
	return u
}
