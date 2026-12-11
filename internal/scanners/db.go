package scanners

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DB is a scanner's own vulnerability database, fetched by the scanner's pinned image once and kept between checks
// instead of downloaded again by every run. Each run reads a private copy, so runs at once never share (or lock)
// one database, and a check still works offline while the kept copy is fresh enough for the scanner.
type DB struct {
	Mount   string     `yaml:"mount"`    // where the scanner finds it, e.g. /db ({db} in args and env)
	Fetch   [][]string `yaml:"fetch"`    // the image's own commands that fill {db}; run in order, once per refresh
	Env     []string   `yaml:"env"`      // KEY=VALUE for the fetch and every run
	ScanEnv []string   `yaml:"scan_env"` // KEY=VALUE for the runs only (e.g. no update of their own)
}

// DBFresh is how long a fetched database is used before the next check fetches it again.
const DBFresh = 6 * time.Hour

// DBKeep is how long a replaced database stays, for a check that may still be copying it.
const DBKeep = 24 * time.Hour

var dbEnvRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}=[^\x00\n]{0,512}$`)

func (d *DB) check(s *Scanner) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("scanner %q: db: "+format, append([]any{s.Name}, a...)...)
	}
	if s.Target != Repo || s.Network != "internet" {
		return bad("only a repo scanner on the internet fetches a database")
	}
	if !strings.HasPrefix(d.Mount, "/") || strings.Contains(d.Mount, "..") || d.Mount == s.OutMount ||
		d.Mount == "/src" {
		return bad("mount must be an absolute path of its own")
	}
	if len(d.Fetch) == 0 || len(d.Fetch) > 4 {
		return bad("fetch needs one to four commands")
	}
	only := func(a string) error {
		for _, h := range holderRe.FindAllString(a, -1) {
			if h != "{db}" {
				return bad("%s: only {db} is given to a fetch or its environment", h)
			}
		}
		return nil
	}
	for _, c := range d.Fetch {
		if len(c) == 0 {
			return bad("a fetch command is empty")
		}
		for _, a := range c {
			if err := only(a); err != nil {
				return err
			}
		}
	}
	for _, e := range append(append([]string{}, d.Env...), d.ScanEnv...) {
		if !dbEnvRe.MatchString(e) {
			return bad("%q is not KEY=VALUE", e)
		}
		if err := only(e); err != nil {
			return err
		}
	}
	return nil
}

// dbs fetches each scanner's database at most once per check, whichever of its runs asks first.
type dbs struct {
	mu  sync.Mutex
	got map[string]*dbOnce
}

type dbOnce struct {
	once sync.Once
	dir  string // the kept copy every run of this check copies
	note string // where it came from, for the run's note
	err  error
}

func (d *dbs) get(ctx context.Context, p *Plan, s *Scanner, image string) (string, string, error) {
	d.mu.Lock()
	if d.got == nil {
		d.got = map[string]*dbOnce{}
	}
	o := d.got[s.Name]
	if o == nil {
		o = &dbOnce{}
		d.got[s.Name] = o
	}
	d.mu.Unlock()
	o.once.Do(func() { o.dir, o.note, o.err = p.keptDB(ctx, s, image, time.Now()) })
	return o.dir, o.note, o.err
}

// keptDB returns a kept database younger than DBFresh, or fetches a new one; when the fetch fails it falls back
// to the last kept copy (and says so), and fails only when there is none.
func (p *Plan) keptDB(ctx context.Context, s *Scanner, image string, now time.Time) (string, string, error) {
	if p.Cache == "" {
		return "", "", errors.New("no cache folder for scanner databases")
	}
	root := filepath.Join(p.Cache, "db", s.Name)
	if err := os.MkdirAll(root, 0o755); err != nil {
		return "", "", err
	}
	kept, at := newestDB(root)
	if kept != "" && now.Sub(at) < DBFresh {
		return kept, "database fetched " + ago(now.Sub(at)) + " ago, reused", nil
	}
	dir, err := p.fetchDB(ctx, s, image, root, now)
	if err != nil {
		if kept != "" {
			return kept, fmt.Sprintf("could not refresh its database (%s); used the copy fetched %s ago",
				clean(err.Error(), 200), ago(now.Sub(at))), nil
		}
		return "", "", fmt.Errorf("its database could not be fetched: %w", err)
	}
	pruneDBs(root, dir, now, p.Log)
	return dir, "database fetched for this check", nil
}

// fetchDB runs the fetch commands into a new folder and publishes it in one rename, so a half-fetched database
// is never used.
func (p *Plan) fetchDB(ctx context.Context, s *Scanner, image, root string, now time.Time) (string, error) {
	tmp, err := os.MkdirTemp(root, ".fetch-")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(tmp, 0o777); err != nil { // the image writes as its own user
		os.RemoveAll(tmp)
		return "", err
	}
	fmt.Fprintf(p.Log, "%s: %s fetching its database, once\n", p.Mode, s.Name)
	for _, c := range s.DB.Fetch {
		if err := p.runFetch(ctx, s, image, tmp, c); err != nil {
			os.RemoveAll(tmp)
			return "", err
		}
	}
	dir := filepath.Join(root, "v-"+strconv.FormatInt(now.UnixNano(), 10))
	if err := os.Rename(tmp, dir); err != nil {
		os.RemoveAll(tmp)
		return "", err
	}
	return dir, nil
}

func (p *Plan) runFetch(ctx context.Context, s *Scanner, image, into string, cmd []string) error {
	name := randName()
	args := []string{"run", "--rm", "--name", name, "--label", "securenetes.io/scan=1",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "1024", "--memory", strconv.Itoa(ScannerMemory),
		"-v", into + ":" + s.DB.Mount + ":rw"}
	args = append(args, proxyArgs(p.HostNet)...)
	for _, e := range s.DB.Env {
		args = append(args, "-e", strings.ReplaceAll(e, "{db}", s.DB.Mount))
	}
	args = append(args, image)
	for _, a := range cmd {
		args = append(args, strings.ReplaceAll(a, "{db}", s.DB.Mount))
	}
	fctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	c := exec.CommandContext(fctx, p.Docker[0], append(p.Docker[1:], args...)...)
	tail := &lastBytes{max: 16 << 10}
	c.Stdout, c.Stderr = tail, tail
	c.WaitDelay = 5 * time.Second
	err := c.Run()
	_ = exec.Command(p.Docker[0], append(p.Docker[1:], "rm", "-f", name)...).Run()
	if fctx.Err() != nil {
		return fmt.Errorf("fetch stopped after %s", s.timeout)
	}
	if err != nil {
		return fmt.Errorf("%v: %s", err, clean(why(tail.String(), 200), 220))
	}
	return nil
}

// newestDB is the newest published copy and when it was fetched.
func newestDB(root string) (string, time.Time) {
	vs := dbVersions(root)
	if len(vs) == 0 {
		return "", time.Time{}
	}
	v := vs[len(vs)-1]
	return v.dir, v.at
}

type dbVersion struct {
	dir string
	at  time.Time
}

func dbVersions(root string) []dbVersion {
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var vs []dbVersion
	for _, e := range ents {
		n, ok := strings.CutPrefix(e.Name(), "v-")
		if !ok || !e.IsDir() {
			continue
		}
		ns, err := strconv.ParseInt(n, 10, 64)
		if err != nil || ns <= 0 {
			continue
		}
		vs = append(vs, dbVersion{filepath.Join(root, e.Name()), time.Unix(0, ns)})
	}
	sort.Slice(vs, func(i, j int) bool { return vs[i].at.Before(vs[j].at) })
	return vs
}

// pruneDBs removes copies replaced more than DBKeep ago (a check that started earlier may still read the last one),
// and fetches that never finished.
func pruneDBs(root, keep string, now time.Time, log io.Writer) {
	vs := dbVersions(root)
	for i, v := range vs {
		if v.dir == keep || i >= len(vs)-2 || now.Sub(v.at) < DBKeep {
			continue
		}
		if err := os.RemoveAll(v.dir); err != nil {
			fmt.Fprintf(log, "could not remove an old scanner database %s: %v\n", v.dir, err)
		}
	}
	ents, _ := os.ReadDir(root)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".fetch-") {
			if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > DBKeep {
				if err := os.RemoveAll(filepath.Join(root, e.Name())); err != nil {
					fmt.Fprintf(log, "could not remove an unfinished scanner database %s: %v\n", e.Name(), err)
				}
			}
		}
	}
}

// copyDB makes the private copy one run reads (and may write to, e.g. a lazily fetched extra index). Only folders
// and regular files are copied: a link in a fetched database is refused.
func copyDB(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		to := filepath.Join(dst, rel)
		switch {
		case d.IsDir():
			if err := os.MkdirAll(to, 0o777); err != nil {
				return err
			}
			return os.Chmod(to, 0o777) // the scanner runs as its image's own user
		case d.Type().IsRegular():
			return copyFile(path, to)
		default:
			return fmt.Errorf("database file %s is not a regular file", rel)
		}
	})
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chmod(to, 0o666) // the scanner may open it for writing as its image's own user
}

func ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "under a minute"
	case d < time.Hour:
		return strconv.Itoa(int(d.Minutes())) + " min"
	case d < 48*time.Hour:
		return strconv.Itoa(int(d.Hours())) + " h"
	default:
		return strconv.Itoa(int(d.Hours()/24)) + " days"
	}
}
