package scanners

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mzpworkspace/securenetes/internal/rules"
)

// App is a company app running in the mirror.
type App struct {
	Name string // what the company calls it (image or workload)
	URL  string // how the mirror reaches it, e.g. http://app-1:8080
}

// Plan is one check: what to read, which apps in the mirror to attack, and how long it may take.
type Plan struct {
	Mode     Mode
	Src      []string  // the company's folders (read-only)
	Apps     []App     // apps already running on Net
	Net      string    // the mirror's internal network ("" when no app runs)
	Docker   []string  // docker command, e.g. ["docker"] or ["sudo", "docker"]
	Work     string    // scratch folder for scanner output
	Cache    string    // where pinned assets are kept between checks
	HostNet  bool      // repo scanners that need the internet use the host network (a proxy on 127.0.0.1)
	Day      time.Time // which day's pool order to use (zero: today)
	Prover   *Prover   // proves web leads on the mirror (nil: they stay leads)
	Only     []string  // run only these scanners (by name); empty runs the whole mode
	Parallel int       // scanners at once (1, the default: one after another; at most 16)
	Log      io.Writer
}

// Run is what one scanner run did.
type Run struct {
	Scanner string        `json:"scanner"`
	Mode    string        `json:"mode"`
	Target  string        `json:"target"`
	Status  string        `json:"status"` // done | failed | skipped
	Leads   int           `json:"leads"`
	Took    time.Duration `json:"took_ns"`
	Proven  int           `json:"proven,omitempty"` // leads the mirror proved
	Note    string        `json:"note,omitempty"`
}

// Result of one check.
type Result struct {
	Mode     Mode
	Findings []rules.Finding
	Runs     []Run
	Estimate time.Duration
	Took     time.Duration
}

// Job is one scanner against one target.
type Job struct {
	Scanner *Scanner
	Target  string // folder or URL
	Name    string // what the company calls the target
}

// Order is the run order for a day: core scanners by mode, then the daily pool, turned by one place each day.
func (c *Catalog) Order(m Mode, day time.Time) []*Scanner {
	var core, pool []*Scanner
	for _, s := range c.For(m) {
		if s.Rotate {
			pool = append(pool, s)
		} else {
			core = append(core, s)
		}
	}
	// the pool turns by one place a day: each scanner leads the line once every len(pool) days
	if n := len(pool); n > 1 {
		sort.SliceStable(pool, func(i, j int) bool { return pool[i].Name < pool[j].Name })
		k := int(day.UTC().Unix()/86400) % n
		pool = append(pool[k:], pool[:k]...)
	}
	return append(core, pool...)
}

// Jobs lists what a check will run, in order, and how long it should take.
func (c *Catalog) Jobs(p Plan) ([]Job, time.Duration) {
	var jobs []Job
	var est time.Duration
	day := p.Day
	if day.IsZero() {
		day = time.Now()
	}
	only := map[string]bool{}
	for _, n := range p.Only {
		only[n] = true
	}
	for _, s := range c.Order(p.Mode, day) {
		if len(only) > 0 && !only[s.Name] {
			continue
		}
		switch s.Target {
		case Repo:
			for _, d := range p.Src {
				jobs = append(jobs, Job{s, d, d})
				est += s.estimate
			}
		case Web:
			for _, a := range p.Apps {
				jobs = append(jobs, Job{s, a.URL, a.Name})
				est += s.estimate
			}
		}
	}
	if cp := p.Mode.Cap(); est > cp {
		est = cp
	}
	return jobs, est
}

// Estimate says how long a check with this plan should take (never more than its mode allows).
func (c *Catalog) Estimate(p Plan) time.Duration {
	_, e := c.Jobs(p)
	return e
}

func randName() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return "sn-scan-" + hex.EncodeToString(b)
}

// Execute runs every scanner of the plan's mode, one after another, inside the mode's time budget. A scanner whose
// estimate no longer fits is skipped and said so; a scanner that fails is said so and the next one still runs.
func (c *Catalog) Execute(ctx context.Context, p Plan) (*Result, error) {
	if len(p.Docker) == 0 {
		return nil, errors.New("no docker command")
	}
	for _, a := range p.Apps {
		u, err := url.Parse(a.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || p.Net == "" {
			return nil, fmt.Errorf("app %q: web scanners only run against an app in the mirror (http://alias:port)", a.Name)
		}
	}
	if p.Log == nil {
		p.Log = io.Discard
	}
	jobs, est := c.Jobs(p)
	workers := min(max(p.Parallel, 1), 16)
	if workers > 1 { // with N at once the whole check takes about 1/N as long
		est = est / time.Duration(workers)
	}
	res := &Result{Mode: p.Mode, Estimate: est}
	budget := p.Mode.Cap()
	start := time.Now()
	proved := map[string]string{} // kind, app, path, param -> evidence, so a lead two scanners report is proved once
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	runs := make([]Run, len(jobs))
	found := make([][]rules.Finding, len(jobs))
	var mu sync.Mutex // guards proved and the log
	one := func(i int) {
		j := jobs[i]
		left := budget - time.Since(start)
		r := Run{Scanner: j.Scanner.Name, Mode: j.Scanner.Mode, Target: j.Name}
		defer func() { runs[i] = r }()
		if j.Scanner.estimate > left {
			r.Status, r.Note = "skipped", fmt.Sprintf("no time left in the %s budget (%s left, needs about %s)",
				p.Mode, left.Round(time.Second), j.Scanner.estimate)
			if j.Scanner.Rotate {
				r.Note += "; it is in the daily pool, which turns by one place a day, so it runs first on a coming day"
			}
			return
		}
		if j.Scanner.Target == Repo && len(j.Scanner.Files) > 0 && !hasFiles(j.Target, j.Scanner.Files) {
			r.Status, r.Note = "skipped", "nothing of its kind here ("+strings.Join(j.Scanner.Files, ", ")+")"
			return
		}
		limit := min(j.Scanner.timeout, left)
		mu.Lock()
		fmt.Fprintf(p.Log, "%s: %s on %s (up to %s)\n", p.Mode, j.Scanner.Name, j.Name, limit.Round(time.Second))
		mu.Unlock()
		t0 := time.Now()
		leads, err := c.runOne(ctx, p, j, limit)
		r.Took = time.Since(t0)
		if err != nil {
			r.Status, r.Note = "failed", err.Error()
			return
		}
		r.Status, r.Leads = "done", len(leads)
		if j.Scanner.Target == Web && p.Prover != nil {
			mu.Lock() // proofs run one at a time: they share one record of what was proved
			r.Proven = proveAll(ctx, p.Prover, j.Target, leads, proved)
			mu.Unlock()
		}
		fs := j.Scanner.Findings(leads, j.Name)
		if j.Scanner.Target == Web { // name the company's app, not its address inside the mirror
			short := strings.TrimSuffix(strings.TrimSuffix(j.Target, ":80"), ":443") // scanners drop default ports
			for k := range fs {
				res := strings.Replace(fs[k].Resource, j.Target, j.Name+" (mirror) ", 1)
				if res == fs[k].Resource {
					res = strings.Replace(res, short, j.Name+" (mirror) ", 1)
				}
				fs[k].Resource = clean(res, 580)
			}
		}
		found[i] = fs
	}
	// workers take the jobs in order: with one worker, one after another; with more, that many at a time
	next := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				one(i)
			}
		}()
	}
	for i := range jobs {
		next <- i
	}
	close(next)
	wg.Wait()
	res.Runs = runs
	for _, fs := range found { // in job order, whatever finished first
		res.Findings = append(res.Findings, fs...)
	}
	res.Findings = dedupe(res.Findings)
	res.Took = time.Since(start)
	return res, nil
}

// MaxProofs caps the leads one check tries to prove.
const MaxProofs = 100

// proveAll asks the prover about every provable lead of one web run and marks the ones it proved.
func proveAll(ctx context.Context, pr *Prover, base string, leads []Lead, done map[string]string) int {
	n := 0
	for i := range leads {
		l := &leads[i]
		if l.Kind == "" {
			continue
		}
		k := strings.Join([]string{l.Kind, base, l.Path, l.Param}, "\x00")
		ev, seen := done[k]
		if !seen {
			if len(done) >= MaxProofs || ctx.Err() != nil {
				continue
			}
			ev = pr.Prove(ctx, base, *l)
			done[k] = ev
		}
		if ev != "" {
			l.Proven = ev
			n++
		}
	}
	return n
}

// dedupe keeps one finding per lead and place when a deeper scanner reports what a quicker one already did (the
// same template or plugin): the deeper scanner's, which ran later and saw more, replaces the earlier one.
func dedupe(in []rules.Finding) []rules.Finding {
	idx := map[string]int{}
	var out []rules.Finding
	for _, f := range in {
		what := f.Title
		if _, rest, ok := strings.Cut(f.Title, ": "); ok {
			what = rest
		}
		where, _, _ := strings.Cut(f.Resource, " (+")
		k := what + "\x00" + where
		if i, ok := idx[k]; ok {
			out[i] = f
			continue
		}
		idx[k] = len(out)
		out = append(out, f)
	}
	return out
}

func (c *Catalog) runOne(ctx context.Context, p Plan, j Job, limit time.Duration) ([]Lead, error) {
	s := j.Scanner
	out, err := os.MkdirTemp(p.Work, s.Name+"-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(out)
	if err := os.Chmod(out, 0o777); err != nil { // scanners run as their image's own user
		return nil, err
	}
	name := randName()
	args := []string{"run", "--rm", "--name", name, "--label", "securenetes.io/scan=1",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "1024", "--memory", "3g",
		"-v", out + ":" + s.OutMount + ":rw"}
	repl := map[string]string{"{out}": s.OutMount}
	switch s.Target {
	case Repo:
		abs, err := filepath.Abs(j.Target)
		if err != nil {
			return nil, err
		}
		args = append(args, "-v", abs+":/src:ro")
		repl["{src}"] = "/src"
		if s.Network == "none" {
			args = append(args, "--network", "none")
		} else {
			args = append(args, proxyArgs(p.HostNet)...)
		}
	case Web:
		args = append(args, "--network", p.Net)
		repl["{url}"] = j.Target
		if u, err := url.Parse(j.Target); err == nil {
			repl["{host}"] = u.Hostname()
		}
	}
	if s.Asset != nil {
		dir, err := fetchAsset(ctx, p.Cache, s.Asset)
		if err != nil {
			return nil, err
		}
		args = append(args, "-v", dir+":"+s.Asset.Mount+":ro")
		repl["{assets}"] = s.Asset.Mount
	}
	args = append(args, s.Image)
	for _, a := range s.Args {
		for k, v := range repl {
			a = strings.ReplaceAll(a, k, v)
		}
		args = append(args, a)
	}
	rctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	cmd := exec.CommandContext(rctx, p.Docker[0], append(p.Docker[1:], args...)...)
	var tail bytes.Buffer
	printed := &capped{max: 64 << 20}
	cmd.Stdout, cmd.Stderr = io.Discard, &tail
	if s.Output == "-" {
		cmd.Stdout = printed
	}
	cmd.WaitDelay = 5 * time.Second // a killed CLI whose children still hold its output does not block the check
	runErr := cmd.Run()
	// a cancelled docker CLI leaves the container running: remove it whatever happened
	_ = exec.Command(p.Docker[0], append(p.Docker[1:], "rm", "-f", name)...).Run()
	if rctx.Err() != nil {
		return nil, fmt.Errorf("stopped after %s (its time limit)", limit.Round(time.Second))
	}
	var raw []byte
	if s.Output == "-" {
		if printed.over {
			return nil, fmt.Errorf("printed more than %d MB", printed.max>>20)
		}
		if raw = printed.buf.Bytes(); len(bytes.TrimSpace(raw)) == 0 {
			err = errors.New("printed nothing")
		}
	} else {
		raw, err = readOutput(out, s.Output)
		if err != nil && s.Format == Sqlmap && runErr == nil {
			return nil, nil // sqlmap writes a log only for a target it could inject: none means none found
		}
	}
	if err != nil {
		msg := strings.TrimSpace(tail.String())
		if r := []rune(msg); len(r) > 300 {
			msg = string(r[len(r)-300:])
		}
		if runErr != nil {
			return nil, fmt.Errorf("%v: %s", runErr, clean(msg, 300))
		}
		return nil, fmt.Errorf("no output (%v): %s", err, clean(msg, 300))
	}
	if s.Format == Nuclei && len(bytes.TrimSpace(raw)) == 0 {
		// nuclei writes nothing when it finds nothing, and also when it dies: only a clean exit counts as "none"
		if runErr != nil || bytes.Contains(tail.Bytes(), []byte("FTL")) {
			return nil, fmt.Errorf("%v: %s", runErr, clean(lastRunes(tail.String(), 300), 300))
		}
		return nil, nil
	}
	return Parse(s.Format, raw)
}

// hasFiles reports whether a folder holds a file whose name matches one of the patterns (vendored and VCS folders
// are not searched; the walk stops after 200,000 entries).
func hasFiles(root string, patterns []string) bool {
	found, seen := false, 0
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		seen++
		if err != nil || found || seen > 200000 {
			return filepath.SkipAll
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", ".securenetes":
				if path != root {
					return filepath.SkipDir
				}
			}
			return nil
		}
		for _, p := range patterns {
			if ok, _ := filepath.Match(p, d.Name()); ok {
				found = true
				return filepath.SkipAll
			}
		}
		return nil
	})
	return found
}

func lastRunes(s string, n int) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > n {
		return string(r[len(r)-n:])
	}
	return s
}

// readOutput reads the scanner's report; a * in its name (e.g. */log for one folder per target) joins every match.
func readOutput(dir, name string) ([]byte, error) {
	if !strings.Contains(name, "*") {
		return os.ReadFile(filepath.Join(dir, name))
	}
	m, err := filepath.Glob(filepath.Join(dir, name))
	if err != nil || len(m) == 0 {
		return nil, fmt.Errorf("no file matches %s", name)
	}
	sort.Strings(m)
	var all []byte
	for _, f := range m {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		all = append(append(all, b...), '\n')
	}
	return all, nil
}

// capped keeps what a scanner prints, up to max bytes.
type capped struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if c.buf.Len()+len(p) > c.max {
		c.over = true
		return len(p), nil
	}
	return c.buf.Write(p)
}

// proxyArgs passes the machine's proxy and extra CA to a scanner that fetches its database, so it works behind a
// company proxy. With hostNet the scanner shares the host's network (needed when the proxy listens on 127.0.0.1).
func proxyArgs(hostNet bool) []string {
	var a []string
	if hostNet {
		a = append(a, "--network", "host")
	}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"} {
		if v := os.Getenv(k); v != "" {
			a = append(a, "-e", k+"="+v)
		}
	}
	if ca := os.Getenv("SSL_CERT_FILE"); ca != "" {
		if abs, err := filepath.Abs(ca); err == nil {
			if _, err := os.Stat(abs); err == nil {
				a = append(a, "-v", abs+":/etc/securenetes-ca.crt:ro", "-e", "SSL_CERT_FILE=/etc/securenetes-ca.crt",
					"-e", "REQUESTS_CA_BUNDLE=/etc/securenetes-ca.crt")
			}
		}
	}
	return a
}

// fetchAsset clones a pinned tag once into the cache (shallow, no hooks, no prompts) and reuses it.
func fetchAsset(ctx context.Context, cache string, a *Asset) (string, error) {
	if cache == "" {
		return "", errors.New("no cache folder for scanner assets")
	}
	key := strings.NewReplacer("https://", "", "/", "_", ":", "_").Replace(a.Git) + "@" + strings.ReplaceAll(a.Ref, "/", "_")
	dir := filepath.Join(cache, key)
	if st, err := os.Stat(filepath.Join(dir, ".sn-complete")); err == nil && !st.IsDir() {
		return dir, nil
	}
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(cache, ".fetch-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	cctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cctx, "git", "-c", "core.hooksPath=/dev/null", "clone", "--quiet", "--depth", "1",
		"--branch", a.Ref, "--", a.Git, filepath.Join(tmp, "repo"))
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1")
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("could not fetch %s at %s: %s", a.Git, a.Ref, clean(errb.String(), 200))
	}
	_ = os.RemoveAll(filepath.Join(tmp, "repo", ".git"))
	if err := os.WriteFile(filepath.Join(tmp, "repo", ".sn-complete"), []byte(a.Ref+"\n"), 0o644); err != nil {
		return "", err
	}
	_ = os.RemoveAll(dir)
	if err := os.Rename(filepath.Join(tmp, "repo"), dir); err != nil {
		return "", err
	}
	return dir, nil
}
