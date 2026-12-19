// Package host reads a Linux host without changing it, finds the holes an attacker uses to get in and to
// become root, and writes the heal as a script for the real host.
//
// The snapshot keeps configuration only: account names, IDs and shells, whether a password is set (never the
// hash), the SSH and sudo files as written, setuid files and the modes of critical system files. The mirror
// (package prove) rebuilds the same host from it; attacks run there, never on the real host.
package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Kind marks a Securenetes host snapshot (files end in .snhost.json).
const Kind = "securenetes.host/v1"

// Suffix of snapshot files; the hosts pack picks them up.
const Suffix = ".snhost.json"

// Bounds that keep a collection fast and small on any host.
const (
	maxFileBytes  = 256 << 10 // one config file
	maxSUIDWalk   = 50000     // files looked at while searching for setuid binaries
	maxIncludes   = 32        // sshd Include files
	maxSudoFiles  = 64        // files in /etc/sudoers.d
	maxUsers      = 5000
	maxSUIDResult = 500
)

// Password states. The hash itself is never read into the snapshot.
const (
	PwSet     = "set"
	PwEmpty   = "empty"
	PwLocked  = "locked"
	PwUnknown = "unknown" // /etc/shadow was not readable (collect as root to know)
)

// OS identifies the distribution (from /etc/os-release).
type OS struct {
	ID        string `json:"id"`
	VersionID string `json:"version_id"`
	Name      string `json:"name"`
}

// User is one local account.
type User struct {
	Name     string   `json:"name"`
	UID      int      `json:"uid"`
	GID      int      `json:"gid"`
	Home     string   `json:"home"`
	Shell    string   `json:"shell"`
	Password string   `json:"password"` // set | empty | locked | unknown
	Groups   []string `json:"groups"`
}

// File is a configuration file kept as written (no secrets live in these files).
type File struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// Snapshot is everything the mirror needs to rebuild the host.
type Snapshot struct {
	Kind          string   `json:"kind"`
	Hostname      string   `json:"hostname"`
	Taken         string   `json:"taken"`
	OS            OS       `json:"os"`
	Users         []User   `json:"users"`
	SSHD          []File   `json:"sshd"`          // sshd_config, then its Include files in order
	SSHDOptions   Options  `json:"sshd_options"`  // effective global options (first value wins)
	Sudoers       []File   `json:"sudoers"`       // /etc/sudoers and /etc/sudoers.d/*
	SudoReadable  bool     `json:"sudo_readable"` // false: collect as root to see sudo rules
	SUID          []string `json:"suid"`          // setuid-root files
	WorldWritable []string `json:"world_writable"`
	// network (optional: snapshots from before the network mirror still load)
	Role     string    `json:"role,omitempty"`    // foothold | admin, set with `collect host --role`
	Addrs    []Addr    `json:"addrs,omitempty"`   // IPv4 addresses with their connected prefix
	Gateway  string    `json:"gateway,omitempty"` // default gateway
	Listens  []Listen  `json:"listens,omitempty"` // listening TCP sockets
	Conns    []Conn    `json:"conns,omitempty"`   // established TCP flows (the ones the business uses)
	Firewall *Firewall `json:"firewall,omitempty"`
}

// Options are sshd keywords (lower case) and their first value.
type Options map[string]string

// CriticalFiles: anyone who can write one of these can become root.
var CriticalFiles = []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/crontab",
	"/etc/ssh/sshd_config"}

var suidDirs = []string{"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/libexec", "/opt"}

func readSmall(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", p)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxFileBytes {
		return "", fmt.Errorf("%s is larger than %d bytes", p, maxFileBytes)
	}
	return string(b), nil
}

// Collect reads the host rooted at root ("/" for this machine). It never writes anything.
func Collect(root string) (*Snapshot, error) {
	if root == "" {
		root = "/"
	}
	at := func(p string) string { return filepath.Join(root, filepath.FromSlash(p)) }
	s := &Snapshot{Kind: Kind, Taken: time.Now().UTC().Format(time.RFC3339), SSHDOptions: Options{}}
	if h, err := readSmall(at("/etc/hostname")); err == nil {
		s.Hostname = strings.TrimSpace(h)
	}
	if s.Hostname == "" && root == "/" {
		s.Hostname, _ = os.Hostname()
	}
	if s.Hostname == "" {
		s.Hostname = "host"
	}
	osr, err := readSmall(at("/etc/os-release"))
	if err != nil {
		return nil, fmt.Errorf("SOLUTION: run on a Linux host (no /etc/os-release under %s): %w", root, err)
	}
	s.OS = parseOSRelease(osr)

	passwd, err := readSmall(at("/etc/passwd"))
	if err != nil {
		return nil, fmt.Errorf("cannot read /etc/passwd: %w", err)
	}
	shadow, shErr := readSmall(at("/etc/shadow"))
	group, _ := readSmall(at("/etc/group"))
	s.Users = parseUsers(passwd, shadow, shErr == nil, group)

	s.SSHD = readSSHD(root)
	s.SSHDOptions = EffectiveSSHD(s.SSHD)
	s.Sudoers, s.SudoReadable = readSudoers(root)
	s.SUID = findSUID(root)
	for _, p := range CriticalFiles {
		if fi, err := os.Lstat(at(p)); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o002 != 0 {
			s.WorldWritable = append(s.WorldWritable, p)
		}
	}
	collectNet(root, s)
	return s, nil
}

func parseOSRelease(text string) OS {
	o := OS{}
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			o.ID = v
		case "VERSION_ID":
			o.VersionID = v
		case "PRETTY_NAME":
			o.Name = v
		}
	}
	return o
}

func parseUsers(passwd, shadow string, shadowOK bool, group string) []User {
	pw := map[string]string{}
	for _, line := range strings.Split(shadow, "\n") {
		f := strings.Split(line, ":")
		if len(f) < 2 || f[0] == "" {
			continue
		}
		switch h := f[1]; {
		case h == "":
			pw[f[0]] = PwEmpty
		case strings.HasPrefix(h, "!") || strings.HasPrefix(h, "*"):
			pw[f[0]] = PwLocked
		default:
			pw[f[0]] = PwSet
		}
	}
	member := map[string][]string{}
	gidName := map[int]string{}
	for _, line := range strings.Split(group, "\n") {
		f := strings.Split(line, ":")
		if len(f) < 4 || f[0] == "" {
			continue
		}
		if gid, err := strconv.Atoi(f[2]); err == nil {
			gidName[gid] = f[0]
		}
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				member[m] = append(member[m], f[0])
			}
		}
	}
	var users []User
	for _, line := range strings.Split(passwd, "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 || f[0] == "" || strings.HasPrefix(f[0], "#") {
			continue
		}
		uid, e1 := strconv.Atoi(f[2])
		gid, e2 := strconv.Atoi(f[3])
		if e1 != nil || e2 != nil {
			continue
		}
		u := User{Name: f[0], UID: uid, GID: gid, Home: f[5], Shell: f[6], Password: PwUnknown, Groups: member[f[0]]}
		if f[1] == "" {
			u.Password = PwEmpty // empty field in /etc/passwd itself: no password at all
		} else if shadowOK {
			if st, ok := pw[f[0]]; ok {
				u.Password = st
			} else if f[1] != "x" {
				u.Password = PwSet
			}
		}
		if g := gidName[gid]; g != "" && !contains(u.Groups, g) {
			u.Groups = append([]string{g}, u.Groups...)
		}
		if u.Groups == nil {
			u.Groups = []string{}
		}
		users = append(users, u)
		if len(users) == maxUsers {
			break
		}
	}
	return users
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// LoginShell reports whether a shell lets the account log in.
func LoginShell(sh string) bool {
	b := path.Base(sh)
	return sh != "" && b != "nologin" && b != "false" && b != "sync" && b != "halt" && b != "shutdown"
}

// readSSHD follows sshd_config and its Include lines (globs, relative to /etc/ssh), in sshd's order.
func readSSHD(root string) []File {
	var out []File
	seen := map[string]bool{}
	var visit func(p string, depth int)
	visit = func(p string, depth int) {
		if depth > 4 || seen[p] || len(out) >= maxIncludes {
			return
		}
		seen[p] = true
		text, err := readSmall(filepath.Join(root, filepath.FromSlash(p)))
		if err != nil {
			return
		}
		out = append(out, File{Path: p, Content: text})
		for _, line := range strings.Split(text, "\n") {
			k, v := keyword(line)
			if k == "match" {
				return
			}
			if k != "include" {
				continue
			}
			for _, pat := range strings.Fields(v) {
				if !strings.HasPrefix(pat, "/") {
					pat = "/etc/ssh/" + pat
				}
				matches, _ := filepath.Glob(filepath.Join(root, filepath.FromSlash(pat)))
				sort.Strings(matches)
				for _, m := range matches {
					rel, err := filepath.Rel(root, m)
					if err == nil {
						visit("/"+filepath.ToSlash(rel), depth+1)
					}
				}
			}
		}
	}
	visit("/etc/ssh/sshd_config", 0)
	return out
}

func keyword(line string) (string, string) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", ""
	}
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return strings.ToLower(line), ""
	}
	return strings.ToLower(line[:i]), strings.Trim(strings.TrimSpace(line[i+1:]), `"=`)
}

// EffectiveSSHD applies sshd's rule: the first value of a keyword wins; Match blocks are left out.
func EffectiveSSHD(files []File) Options {
	o := Options{}
	byPath := map[string]string{}
	for _, f := range files {
		byPath[f.Path] = f.Content
	}
	seen := map[string]bool{}
	var walk func(p string) bool
	walk = func(p string) bool {
		if seen[p] {
			return true
		}
		seen[p] = true
		for _, line := range strings.Split(byPath[p], "\n") {
			k, v := keyword(line)
			switch k {
			case "":
				continue
			case "match":
				return false
			case "include":
				for _, pat := range strings.Fields(v) {
					if !strings.HasPrefix(pat, "/") {
						pat = "/etc/ssh/" + pat
					}
					var hits []string
					for _, f := range files {
						if ok, _ := path.Match(pat, f.Path); ok {
							hits = append(hits, f.Path)
						}
					}
					sort.Strings(hits)
					for _, h := range hits {
						if !walk(h) {
							return false
						}
					}
				}
			default:
				if _, set := o[k]; !set {
					o[k] = strings.ToLower(strings.Fields(v + " _")[0])
				}
			}
		}
		return true
	}
	if len(files) > 0 {
		walk(files[0].Path)
	}
	return o
}

func readSudoers(root string) ([]File, bool) {
	main := "/etc/sudoers"
	text, err := readSmall(filepath.Join(root, main))
	if err != nil {
		return nil, false
	}
	out := []File{{Path: main, Content: text}}
	dir := filepath.Join(root, "etc", "sudoers.d")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out, !errors.Is(err, fs.ErrPermission)
	}
	for _, e := range entries {
		n := e.Name()
		// sudo skips names with a dot or ending in ~
		if e.IsDir() || strings.Contains(n, ".") || strings.HasSuffix(n, "~") || len(out) > maxSudoFiles {
			continue
		}
		if t, err := readSmall(filepath.Join(dir, n)); err == nil {
			out = append(out, File{Path: "/etc/sudoers.d/" + n, Content: t})
		}
	}
	return out, true
}

func findSUID(root string) []string {
	var out []string
	walked := 0
	for _, d := range suidDirs {
		base := filepath.Join(root, d)
		_ = filepath.WalkDir(base, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				if e != nil && e.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			walked++
			if walked > maxSUIDWalk || len(out) >= maxSUIDResult {
				return fs.SkipAll
			}
			if !e.Type().IsRegular() {
				return nil
			}
			fi, err := e.Info()
			if err != nil || fi.Mode()&fs.ModeSetuid == 0 {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err == nil {
				out = append(out, "/"+filepath.ToSlash(rel))
			}
			return nil
		})
	}
	sort.Strings(out)
	return dedupe(out)
}

func dedupe(l []string) []string {
	var out []string
	for i, s := range l {
		if i == 0 || s != l[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// maxSnapshotBytes bounds one snapshot file read into memory.
const maxSnapshotBytes = 64 << 20

func readSnapshotFile(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSnapshotBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxSnapshotBytes {
		return nil, fmt.Errorf("SOLUTION: %s is too large to be a host snapshot", p)
	}
	return b, nil
}

// Load reads a snapshot file and checks it is one.
func Load(p string) (*Snapshot, error) {
	b, err := readSnapshotFile(p)
	if err != nil {
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("SOLUTION: %s is not a host snapshot (re-run `securenetes collect host`): %w", p, err)
	}
	if s.Kind != Kind {
		return nil, fmt.Errorf("SOLUTION: %s is not a host snapshot (kind %q, want %q)", p, s.Kind, Kind)
	}
	if err := Validate(&s); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	// effective options are always recomputed from the files, never trusted from the snapshot
	s.SSHDOptions = EffectiveSSHD(s.SSHD)
	return &s, nil
}

// Save writes a snapshot readable only by its owner (it lists accounts).
func Save(s *Snapshot, p string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, p)
}

// Find lists snapshot files under the roots.
func Find(roots []string) []string {
	var out []string
	for _, r := range roots {
		fi, err := os.Stat(r)
		if err != nil {
			continue
		}
		if !fi.IsDir() {
			if strings.HasSuffix(r, Suffix) {
				out = append(out, r)
			}
			continue
		}
		_ = filepath.WalkDir(r, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if e.IsDir() && (e.Name() == ".git" || e.Name() == "node_modules" || e.Name() == ".securenetes") {
				return fs.SkipDir
			}
			if !e.IsDir() && strings.HasSuffix(p, Suffix) {
				out = append(out, p)
			}
			return nil
		})
	}
	sort.Strings(out)
	return out
}

var (
	reHost    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$`)
	reName    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}\$?$`)
	reOSField = regexp.MustCompile(`^[A-Za-z0-9._-]{0,32}$`)
	reSafe    = regexp.MustCompile(`^/[A-Za-z0-9._/+-]{1,255}$`)
	reSudoD   = regexp.MustCompile(`^/etc/sudoers\.d/[A-Za-z0-9_-]{1,64}$`)
	reIface   = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,15}$`)
)

func absClean(p string) bool {
	return p == "/" || (reSafe.MatchString(p) && path.Clean(p) == p && !strings.Contains(p, ".."))
}

// Validate refuses a snapshot that could do more than describe a host: it comes from a machine that may
// already be compromised, and its names and paths end up in the mirror build and in a script for root.
func Validate(s *Snapshot) error {
	bad := func(what, v string) error {
		return fmt.Errorf("SOLUTION: re-collect the host with `securenetes collect host`; this snapshot is refused "+
			"(%s %q is not allowed)", what, v)
	}
	if !reHost.MatchString(s.Hostname) {
		return bad("hostname", s.Hostname)
	}
	if !reOSField.MatchString(s.OS.ID) || !reOSField.MatchString(s.OS.VersionID) {
		return bad("OS", s.OS.ID+" "+s.OS.VersionID)
	}
	if len(s.Users) > maxUsers || len(s.SSHD) > maxIncludes || len(s.Sudoers) > maxSudoFiles+1 || len(s.SUID) > maxSUIDResult {
		return bad("size", "too many entries")
	}
	for _, u := range s.Users {
		if !reName.MatchString(u.Name) || u.UID < 0 || u.GID < 0 {
			return bad("account", u.Name)
		}
		for _, p := range []string{u.Home, u.Shell} {
			if !absClean(p) {
				return bad("path", p)
			}
		}
		for _, g := range u.Groups {
			if !reName.MatchString(g) {
				return bad("group", g)
			}
		}
		switch u.Password {
		case PwSet, PwEmpty, PwLocked, PwUnknown:
		default:
			return bad("password state", u.Password)
		}
	}
	for _, f := range s.SSHD {
		if !absClean(f.Path) || !strings.HasPrefix(f.Path, "/etc/ssh/") || len(f.Content) > maxFileBytes {
			return bad("sshd file", f.Path)
		}
	}
	for _, f := range s.Sudoers {
		if (f.Path != "/etc/sudoers" && !reSudoD.MatchString(f.Path)) || len(f.Content) > maxFileBytes {
			return bad("sudoers file", f.Path)
		}
	}
	for _, p := range s.SUID {
		if !absClean(p) {
			return bad("setuid path", p)
		}
	}
	for _, p := range s.WorldWritable {
		if !contains(CriticalFiles, p) {
			return bad("system file", p)
		}
	}
	return validateNet(s)
}
