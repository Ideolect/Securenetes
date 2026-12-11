package scanners

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// dbDocker fetches a database (one file) when asked to, and as a scanner reads it: it fails when its /db holds no
// database, and writes the SARIF fixture otherwise. With a file named "nofetch" in dir every fetch fails.
func dbDocker(t *testing.T, dir string) []string {
	t.Helper()
	fakeDocker(t, dir) // writes the SARIF fixture
	script := filepath.Join(dir, "dbdocker")
	body := `#!/bin/sh
echo "$@" >> "` + filepath.Join(dir, "calls") + `"
[ "$1" = rm ] && exit 0
out=""; db=""; prev=""
for a in "$@"; do
  case "$prev" in -v) case "$a" in *:/out:rw) out="${a%%:/out:rw}";; *:/db:rw) db="${a%%:/db:rw}";; esac;; esac
  prev="$a"
done
case "$*" in
  *fetchdb*)
    [ -e "` + filepath.Join(dir, "nofetch") + `" ] && { echo "no route to the database" >&2; exit 1; }
    mkdir -p "$db/5" && echo fresh > "$db/5/vulnerability.db"; exit 0;;
esac
[ -f "$db/5/vulnerability.db" ] || { echo "no database" >&2; exit 2; }
echo "$db" >> "` + filepath.Join(dir, "dbs") + `"
cp "` + filepath.Join(dir, "fixture.sarif") + `" "$out/o.sarif"
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return []string{script}
}

func dbScanner() *Scanner {
	s := good()
	s.Name, s.Network = "withdb", "internet"
	s.Args = []string{"scan", "--cache-dir", "{db}", "{src}"}
	s.DB = &DB{Mount: "/db", Fetch: [][]string{{"fetchdb", "{db}"}}, Env: []string{"X_DB={db}"}, ScanEnv: []string{"X_AUTO=false"}}
	return s
}

func TestDBIsFetchedOnceAndEveryRunReadsItsOwnCopy(t *testing.T) {
	dir := t.TempDir()
	docker := dbDocker(t, dir)
	c, err := build([]*Scanner{dbScanner()})
	if err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	p := Plan{Mode: Normal, Src: []string{t.TempDir(), t.TempDir(), t.TempDir()}, Docker: docker, Work: t.TempDir(),
		Cache: cache, Parallel: 3}
	res, err := c.Execute(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res.Runs {
		if r.Status != "done" || r.Note != "database fetched for this check" {
			t.Fatalf("run: %+v", r)
		}
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if n := strings.Count(string(calls), "fetchdb /db"); n != 1 {
		t.Fatalf("fetched %d times:\n%s", n, calls)
	}
	if !strings.Contains(string(calls), "-e X_DB=/db") || !strings.Contains(string(calls), "-e X_AUTO=false") ||
		!strings.Contains(string(calls), "--cache-dir /db") {
		t.Fatalf("env or {db} not passed:\n%s", calls)
	}
	for _, l := range strings.Split(string(calls), "\n") { // the fetch never gets the run-only settings
		if strings.Contains(l, "fetchdb") && strings.Contains(l, "X_AUTO") {
			t.Fatalf("fetch got the run-only env: %s", l)
		}
	}
	used, _ := os.ReadFile(filepath.Join(dir, "dbs"))
	seen := map[string]bool{}
	kept, _ := newestDB(filepath.Join(cache, "db", "withdb"))
	for _, d := range strings.Fields(string(used)) {
		if seen[d] || d == kept {
			t.Fatalf("runs shared a database folder: %s", used)
		}
		seen[d] = true
		if _, err := os.Stat(d); !os.IsNotExist(err) {
			t.Fatalf("a run's copy was left behind: %s", d)
		}
	}
	if len(seen) != 3 || kept == "" {
		t.Fatalf("copies %v, kept %q", seen, kept)
	}

	// the next check within DBFresh reuses it, and works with no route to the database
	if err := os.WriteFile(filepath.Join(dir, "nofetch"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = c.Execute(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if r := res.Runs[0]; r.Status != "done" || !strings.HasSuffix(r.Note, "ago, reused") {
		t.Fatalf("reuse: %+v", r)
	}
	calls, _ = os.ReadFile(filepath.Join(dir, "calls"))
	if n := strings.Count(string(calls), "fetchdb /db"); n != 1 {
		t.Fatalf("a fresh database was fetched again (%d)", n)
	}

	// an old copy is refreshed; when that fails it is still used, and the run says so
	old := filepath.Join(filepath.Dir(kept), "v-"+strconv.FormatInt(time.Now().Add(-7*time.Hour).UnixNano(), 10))
	if err := os.Rename(kept, old); err != nil {
		t.Fatal(err)
	}
	res, err = c.Execute(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if r := res.Runs[0]; r.Status != "done" || !strings.Contains(r.Note, "could not refresh its database") ||
		!strings.Contains(r.Note, "no route to the database") || !strings.Contains(r.Note, "fetched 7 h ago") {
		t.Fatalf("stale fallback: %+v", r)
	}

	// with nothing kept and no fetch, the runs fail and say why
	if err := os.RemoveAll(filepath.Join(cache, "db")); err != nil {
		t.Fatal(err)
	}
	res, err = c.Execute(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res.Runs {
		if r.Status != "failed" || !strings.Contains(r.Note, "its database could not be fetched") {
			t.Fatalf("no database: %+v", r)
		}
	}
	if left, _ := os.ReadDir(filepath.Join(cache, "db", "withdb")); len(left) != 0 {
		t.Fatalf("a failed fetch left %v", left)
	}
}

func TestDBPruneKeepsTheNewestTwoAndWhatIsRecent(t *testing.T) {
	root := t.TempDir()
	now := time.Now()
	mk := func(age time.Duration) string {
		d := filepath.Join(root, "v-"+strconv.FormatInt(now.Add(-age).UnixNano(), 10))
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		return d
	}
	oldest, older, recent, newest := mk(72*time.Hour), mk(48*time.Hour), mk(2*time.Hour), mk(0)
	var log bytes.Buffer
	pruneDBs(root, newest, now, &log)
	for d, want := range map[string]bool{oldest: false, older: false, recent: true, newest: true} {
		if _, err := os.Stat(d); (err == nil) != want {
			t.Fatalf("%s kept=%v, want %v", filepath.Base(d), err == nil, want)
		}
	}
	if log.Len() != 0 {
		t.Fatal(log.String())
	}
	// a link inside a fetched database is never copied
	src := t.TempDir()
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "x")); err != nil {
		t.Fatal(err)
	}
	if err := copyDB(src, t.TempDir()); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("link copied: %v", err)
	}
}

func TestCatalogRefusesUnsafeDBs(t *testing.T) {
	for name, mut := range map[string]func(*Scanner){
		"web scanner":         func(s *Scanner) { s.Target, s.Network, s.Args = Web, "", []string{"{url}"} },
		"offline scanner":     func(s *Scanner) { s.Network = "none" },
		"relative mount":      func(s *Scanner) { s.DB.Mount = "db" },
		"mount on the output": func(s *Scanner) { s.DB.Mount = "/out" },
		"no fetch":            func(s *Scanner) { s.DB.Fetch = nil },
		"empty fetch":         func(s *Scanner) { s.DB.Fetch = [][]string{{}} },
		"src in fetch":        func(s *Scanner) { s.DB.Fetch = [][]string{{"fetch", "{src}"}} },
		"bad env":             func(s *Scanner) { s.DB.Env = []string{"lower=1"} },
		"newline in env":      func(s *Scanner) { s.DB.ScanEnv = []string{"A=1\nB=2"} },
		"db without entry":    func(s *Scanner) { s.DB = nil },
	} {
		s := dbScanner()
		mut(s)
		if _, err := build([]*Scanner{s}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := build([]*Scanner{dbScanner()}); err != nil {
		t.Fatal(err)
	}
	// the shipped catalog's databases pass the same check
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range c.Scanners {
		if s.DB != nil {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d scanners keep a database, want trivy and grype", n)
	}
}
