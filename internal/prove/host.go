package prove

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/internal/host"
)

// AttackerImage is the attacker's machine in a mirror: SSH client, sshpass, netcat and nmap.
const (
	attackerBase  = "alpine:3.20"
	AttackerImage = "securenetes/mirror-attacker:2"
	buildTimeout  = 15 * time.Minute
)

// HostMirror is a running copy of one Linux host, rebuilt from its snapshot.
type HostMirror struct {
	Image       string            // the host's distribution image the copy is built on
	Differences []string          // where the copy is not the same as the host (always shown with the proofs)
	pw          map[string]string // canary passwords of the copy (never the real ones)
	key         string            // attacker-side private key path for footholds
	canary      string            // root-only value planted in the copy (/root/.sn-canary)
	target      string            // container names
	attacker    string
	built       string // image built for this run (removed on Close)
}

// osImage maps the host's distribution to the public image of the same release.
func osImage(o host.OS) (image, family, note string, err error) {
	v := o.VersionID
	major := strings.Split(v, ".")[0]
	switch o.ID {
	case "ubuntu":
		return "ubuntu:" + v, "apt", "", nil
	case "debian":
		return "debian:" + major, "apt", "", nil
	case "amzn":
		if major == "2" {
			return "amazonlinux:2", "yum", "", nil
		}
		return "amazonlinux:" + v, "dnf", "", nil
	case "rocky":
		return "rockylinux:" + major, "dnf", "", nil
	case "almalinux":
		return "almalinux:" + major, "dnf", "", nil
	case "rhel":
		return "rockylinux:" + major, "dnf", "Red Hat's own image is not public: the binary-compatible Rocky Linux " + major + " is used", nil
	case "centos":
		if major == "7" {
			return "centos:7", "yum", "", nil
		}
		return "quay.io/centos/centos:stream" + major, "dnf", "", nil
	case "fedora":
		return "fedora:" + v, "dnf", "", nil
	case "alpine":
		parts := strings.SplitN(v, ".", 3)
		if len(parts) > 2 {
			parts = parts[:2]
		}
		return "alpine:" + strings.Join(parts, "."), "apk", "", nil
	}
	return "", "", "", fmt.Errorf("SOLUTION: no public image for %q %q yet, so no same-to-same mirror can be built; "+
		"the heal plan still applies", o.ID, o.VersionID)
}

// buildArgs lets the mirror's image builds work behind a company proxy: the standard proxy variables are
// passed to the build (Docker keeps them out of the image), SN_MIRROR_BUILD_NETWORK picks the build network
// (e.g. "host" when the proxy listens on localhost) and SN_MIRROR_CA adds the proxy's CA certificate.
func buildArgs() []string {
	var a []string
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"} {
		if v := os.Getenv(k); v != "" {
			a = append(a, "--build-arg", k+"="+v)
		}
	}
	if n := os.Getenv("SN_MIRROR_BUILD_NETWORK"); n != "" {
		a = append(a, "--network", n)
	}
	return a
}

// trustLine installs SN_MIRROR_CA (copied to /sn/ca.crt) before packages are fetched.
func trustLine(family string) string {
	switch family {
	case "dnf", "yum":
		return "cp /sn/ca.crt /etc/pki/ca-trust/source/anchors/sn-mirror-ca.crt && update-ca-trust"
	case "apk":
		return "cat /sn/ca.crt >> /etc/ssl/certs/ca-certificates.crt"
	}
	return "mkdir -p /etc/ssl/certs && cat /sn/ca.crt >> /etc/ssl/certs/ca-certificates.crt && " +
		"echo 'Acquire::https::CAInfo \"/etc/ssl/certs/ca-certificates.crt\";' > /etc/apt/apt.conf.d/99sn-mirror-ca"
}

// contextCA copies SN_MIRROR_CA into a build context; it returns the Dockerfile lines that trust it.
func contextCA(dir, family string) (string, error) {
	ca := os.Getenv("SN_MIRROR_CA")
	if ca == "" {
		return "", nil
	}
	b, err := os.ReadFile(ca)
	if err != nil {
		return "", fmt.Errorf("SN_MIRROR_CA: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), b, 0o600); err != nil {
		return "", err
	}
	return "COPY ca.crt /sn/ca.crt\nRUN " + trustLine(family) + "\n", nil
}

// netPackage names a network tool's package in each distribution family.
func netPackage(family, tool string) string {
	switch tool {
	case "socat", "nftables":
		return tool
	case "iproute":
		if family == "dnf" || family == "yum" {
			return "iproute"
		}
		return "iproute2"
	case "iptables":
		if family == "dnf" {
			return "iptables-nft"
		}
		return "iptables"
	}
	return ""
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func installLine(family string, pkgs []string) string {
	p := strings.Join(pkgs, " ")
	switch family {
	case "apt":
		return "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends " + p +
			" >/dev/null && rm -rf /var/lib/apt/lists/*"
	case "dnf":
		return "dnf install -y -q " + p + " >/dev/null && dnf clean all >/dev/null"
	case "yum":
		return "yum install -y -q " + p + " >/dev/null && yum clean all >/dev/null"
	}
	return "apk add --no-cache -q " + p + " >/dev/null"
}

func packages(family string, s *host.Snapshot) []string {
	var p []string
	switch family {
	case "apt":
		p = []string{"openssh-server", "sudo", "passwd", "procps"}
	case "apk":
		p = []string{"openssh", "sudo", "shadow", "procps"}
	default:
		p = []string{"openssh-server", "sudo", "shadow-utils", "passwd", "procps-ng", "util-linux"}
	}
	need := map[string]bool{}
	for _, f := range s.SUID {
		if pkg := host.Package[host.ShellBinary(f)]; pkg != "" && !contains(p, pkg) {
			need[pkg] = true
		}
	}
	for _, u := range s.Users {
		if strings.HasSuffix(u.Shell, "/bash") && !contains(p, "bash") {
			need["bash"] = true
		}
	}
	for k := range need {
		p = append(p, k)
	}
	sort.Strings(p)
	return p
}

// setupScript rebuilds the host inside the image: accounts, password states, SSH and sudo files exactly
// as written, setuid bits and file modes. Passwords are fresh canaries, never the host's.
func setupScript(s *host.Snapshot, pw map[string]string) string {
	q := func(v string) string { return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'" }
	var b strings.Builder
	b.WriteString("set -eu\n")
	b.WriteString("note() { echo \"$1\" >> /sn/differences; }\n: > /sn/differences\n")
	// groups first (primary by GID, then supplementary by name)
	groups := map[string]bool{}
	for _, u := range s.Users {
		for _, g := range u.Groups {
			groups[g] = true
		}
	}
	var gl []string
	for g := range groups {
		gl = append(gl, g)
	}
	sort.Strings(gl)
	for _, u := range s.Users {
		if len(u.Groups) > 0 {
			fmt.Fprintf(&b, "getent group %s >/dev/null || getent group %d >/dev/null || groupadd -o -g %d %s\n",
				q(u.Groups[0]), u.GID, u.GID, q(u.Groups[0]))
		}
	}
	for _, g := range gl {
		fmt.Fprintf(&b, "getent group %s >/dev/null || groupadd %s\n", q(g), q(g))
	}
	for _, u := range s.Users {
		sh := u.Shell
		fmt.Fprintf(&b, "SH=%s; [ -x \"$SH\" ] || case \"$SH\" in */nologin|*/false|*/sync|*/halt|*/shutdown) ;; *) note \"%s: shell $SH is not in the image, /bin/sh used\"; SH=/bin/sh;; esac\n",
			q(sh), u.Name)
		// an account the image already has takes the host's uid, gid, home and shell (same to same)
		fmt.Fprintf(&b, "if id -u %s >/dev/null 2>&1; then usermod -o -u %d -g %d -d %s -s \"$SH\" %s 2>/dev/null || note %s; "+
			"else useradd -o -m -u %d -g %d -d %s -s \"$SH\" %s; fi\n",
			q(u.Name), u.UID, u.GID, q(u.Home), q(u.Name), q(u.Name+": uid/gid/home could not be matched"), u.UID, u.GID, q(u.Home), q(u.Name))
		fmt.Fprintf(&b, "mkdir -p %s && chown %d:%d %s 2>/dev/null || true\n", q(u.Home), u.UID, u.GID, q(u.Home))
		for _, g := range u.Groups {
			fmt.Fprintf(&b, "usermod -aG %s %s 2>/dev/null || gpasswd -a %s %s >/dev/null 2>&1 || addgroup %s %s >/dev/null 2>&1 || note %s\n",
				q(g), q(u.Name), q(u.Name), q(g), q(u.Name), q(g), q(u.Name+": not added to group "+g))
		}
		switch u.Password {
		case host.PwEmpty:
			fmt.Fprintf(&b, "passwd -d %s >/dev/null\n", q(u.Name))
		case host.PwLocked:
			fmt.Fprintf(&b, "echo %s | chpasswd && passwd -l %s >/dev/null\n", q(u.Name+":"+pw[u.Name]), q(u.Name))
		default:
			fmt.Fprintf(&b, "echo %s | chpasswd\n", q(u.Name+":"+pw[u.Name]))
		}
	}
	// SSH: the host's files only
	if len(s.SSHD) > 0 {
		b.WriteString("rm -f /etc/ssh/sshd_config.d/*\n")
		for _, f := range s.SSHD {
			fmt.Fprintf(&b, "mkdir -p %s && cp /sn/files%s %s\n", q(filepath.Dir(f.Path)), f.Path, q(f.Path))
		}
	} else {
		b.WriteString("note 'no sshd_config on the host: the image default is used'\n")
	}
	b.WriteString("mkdir -p /run/sshd /var/run/sshd && ssh-keygen -A >/dev/null\n")
	b.WriteString("/usr/sbin/sshd -t || { echo 'SOLUTION: the host sshd_config does not load in the mirror' >&2; exit 4; }\n")
	if s.SudoReadable && len(s.Sudoers) > 0 {
		b.WriteString("find /etc/sudoers.d -type f -delete 2>/dev/null || true\n")
		for _, f := range s.Sudoers {
			fmt.Fprintf(&b, "mkdir -p %s && cp /sn/files%s %s && chmod 0440 %s\n", q(filepath.Dir(f.Path)), f.Path, q(f.Path), q(f.Path))
		}
		b.WriteString("visudo -c >/dev/null || note 'sudoers does not parse in the mirror'\n")
	} else {
		b.WriteString("note 'sudo rules were not readable on the host (collect as root): the image default is used'\n")
	}
	for _, p := range s.SUID {
		if host.ShellBinary(p) == "" {
			continue
		}
		fmt.Fprintf(&b, "if [ -f %s ]; then chmod u+s %s; else note %s; fi\n", q(p), q(p), q(p+" is not in the image"))
	}
	for _, p := range s.WorldWritable {
		fmt.Fprintf(&b, "[ -f %s ] && chmod o+w %s\n", q(p), q(p))
	}
	return b.String()
}

// footholds: the accounts the attacker already controls (a stolen SSH key), so local holes can be tried.
func footholds(s *host.Snapshot) (low string, sudoers []string, created bool) {
	inRule := map[string]bool{}
	for _, r := range host.NoPasswordSudo(s) {
		for _, u := range host.Members(s, r.Who) {
			if host.LoginShell(u.Shell) && u.UID != 0 && !inRule[u.Name] {
				inRule[u.Name] = true
				sudoers = append(sudoers, u.Name)
			}
		}
	}
	for _, u := range s.Users {
		if u.UID >= 1000 && u.UID != 65534 && host.LoginShell(u.Shell) && !inRule[u.Name] && u.Password != host.PwEmpty {
			return u.Name, sudoers, false
		}
	}
	return "snprobe", sudoers, true
}

// buildExtra adds what a network mirror needs to a host image: packages, files in /sn and a start command.
type buildExtra struct {
	pkgs  []string
	files map[string]string
	start string // shell run at container start, before sshd
}

// buildHost builds the image of one host from its snapshot. pw holds canary passwords to reuse (an account
// with the same name gets the same canary on every host of a network: password reuse); nil makes fresh ones.
func (m *Mirror) buildHost(s *host.Snapshot, tag string, pw map[string]string, x buildExtra) (*HostMirror, string, error) {
	if err := host.Validate(s); err != nil {
		return nil, "", err
	}
	image, family, note, err := osImage(s.OS)
	if err != nil {
		return nil, "", err
	}
	if pw == nil {
		pw = map[string]string{}
	}
	h := &HostMirror{Image: image, pw: pw}
	if note != "" {
		h.Differences = append(h.Differences, note)
	}
	low, _, created := footholds(s)
	snap := *s
	if created {
		snap.Users = append(append([]host.User(nil), s.Users...), host.User{Name: low, UID: 4242, GID: 4242,
			Home: "/home/" + low, Shell: "/bin/sh", Password: host.PwSet, Groups: []string{low}})
		h.Differences = append(h.Differences, "the host has no ordinary login account: the mirror adds "+low+
			" as the attacker's foothold")
	}
	for _, u := range snap.Users {
		if h.pw[u.Name] == "" {
			h.pw[u.Name] = "canary-" + randHex(8)
		}
	}
	dir, err := os.MkdirTemp("", "sn-host-mirror-")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(dir)
	for name, body := range x.files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			return nil, "", err
		}
	}
	for _, f := range append(append([]host.File(nil), snap.SSHD...), snap.Sudoers...) {
		p := filepath.Join(dir, "files", filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return nil, "", err
		}
		if err := os.WriteFile(p, []byte(f.Content), 0o600); err != nil {
			return nil, "", err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "setup.sh"), []byte(setupScript(&snap, h.pw)), 0o600); err != nil {
		return nil, "", err
	}
	trust, err := contextCA(dir, family)
	if err != nil {
		return nil, "", err
	}
	pkgs := packages(family, &snap)
	for _, p := range x.pkgs {
		if pk := netPackage(family, p); pk != "" && !contains(pkgs, pk) {
			pkgs = append(pkgs, pk)
		}
	}
	cmd := `["/usr/sbin/sshd", "-D", "-e"]`
	if x.start != "" {
		j, _ := json.Marshal([]string{"/bin/sh", "-c", x.start + "; exec /usr/sbin/sshd -D -e"})
		cmd = string(j)
	}
	extraCopy := ""
	for name := range x.files {
		extraCopy += "COPY " + name + " /sn/" + name + "\n"
	}
	docker := fmt.Sprintf("FROM %s\nLABEL %s\n%sRUN %s\nCOPY files /sn/files\nCOPY setup.sh /sn/setup.sh\n%sRUN sh /sn/setup.sh\n"+
		"CMD %s\n", image, label, trust, installLine(family, pkgs), extraCopy, cmd)
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(docker), 0o600); err != nil {
		return nil, "", err
	}
	h.built = tag
	if c, out := m.run(buildTimeout, append(append([]string{"build", "-q"}, buildArgs()...), "-t", h.built, dir)...); c != 0 {
		return nil, "", fmt.Errorf("could not build the mirror of %s on %s: %s", s.Hostname, image, tailOf(out, 600))
	}
	return h, low, nil
}

// StartHost builds the copy of the host and the attacker, both on the mirror's private network.
func (m *Mirror) StartHost(s *host.Snapshot) (*HostMirror, error) {
	h, low, err := m.buildHost(s, "securenetes/mirror-host:"+m.Net, nil, buildExtra{})
	if err != nil {
		return nil, err
	}
	if err := m.ensureAttackerImage(); err != nil {
		m.run(0, "rmi", "-f", h.built)
		return nil, err
	}
	if h.target, err = m.startWith("host", h.built, []string{"--hostname", s.Hostname}, nil); err != nil {
		m.run(0, "rmi", "-f", h.built)
		return nil, err
	}
	if h.attacker, err = m.startWith("attacker", m.attackerImage(), nil, nil, "sleep", "3600"); err != nil {
		return nil, err
	}
	h.canary = "sn-canary-" + randHex(12)
	if c, out := m.run(0, "exec", h.target, "sh", "-c", "printf '%s\\n' \"$1\" > /root/.sn-canary && chmod 600 /root/.sn-canary",
		"sh", h.canary); c != 0 {
		return nil, fmt.Errorf("plant canary: %s", out)
	}
	if _, d := m.run(0, "exec", h.target, "cat", "/sn/differences"); d != "" {
		h.Differences = append(h.Differences, strings.Split(d, "\n")...)
	}
	// the attacker's key, planted on the footholds (as if stolen from a laptop)
	h.key = "/root/.ssh/id_ed25519"
	if c, out := m.run(0, "exec", h.attacker, "sh", "-c", "mkdir -p /root/.ssh && ssh-keygen -q -t ed25519 -N '' -f "+h.key+
		" && cat "+h.key+".pub"); c != 0 {
		return nil, fmt.Errorf("attacker key: %s", out)
	}
	_, pub := m.run(0, "exec", h.attacker, "cat", h.key+".pub")
	_, sudoers, _ := footholds(s)
	for _, u := range append([]string{low}, sudoers...) {
		script := `set -e; H=$(getent passwd "$1" | cut -d: -f6); mkdir -p "$H/.ssh"; printf '%s\n' "$2" >> "$H/.ssh/authorized_keys"; ` +
			`chown -R "$1" "$H/.ssh"; chmod 700 "$H/.ssh"; chmod 600 "$H/.ssh/authorized_keys"`
		if c, out := m.run(0, "exec", h.target, "sh", "-c", script, "sh", u, pub); c != 0 {
			return nil, fmt.Errorf("foothold %s: %s", u, out)
		}
	}
	if !wait(func() bool {
		_, out := m.run(15*time.Second, "exec", h.attacker, "ssh-keyscan", "-T", "2", "host")
		return strings.Contains(out, "ssh-")
	}, 30) {
		return nil, fmt.Errorf("the mirror of %s did not start sshd", s.Hostname)
	}
	return h, nil
}

// fingerprint is the content hash of every file under /etc and the mode of every given path, in the copy.
func (m *Mirror) fingerprint(h *HostMirror, paths []string) map[string]string {
	fp := map[string]string{}
	_, out := m.run(2*time.Minute, "exec", h.target, "sh", "-c", "find /etc -xdev -type f -exec sha256sum {} + 2>/dev/null")
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) == 2 {
			fp["content "+f[1]] = f[0]
		}
	}
	if len(paths) > 0 {
		args := append([]string{"exec", h.target, "stat", "-c", "%n %a"}, paths...)
		_, out := m.run(0, args...)
		for _, l := range strings.Split(out, "\n") {
			if f := strings.Fields(l); len(f) == 2 {
				fp["mode "+f[0]] = f[1]
			}
		}
	}
	return fp
}

// integrity reports what changed between two fingerprints that the heal did not declare.
func integrity(before, after map[string]string, files, modes map[string]bool) []string {
	var bad []string
	seen := map[string]bool{}
	for k := range before {
		seen[k] = true
	}
	for k := range after {
		seen[k] = true
	}
	for k := range seen {
		if before[k] == after[k] {
			continue
		}
		kind, p, _ := strings.Cut(k, " ")
		if (kind == "content" && files[p]) || (kind == "mode" && modes[p]) {
			continue
		}
		bad = append(bad, k)
	}
	sort.Strings(bad)
	return bad
}

// healWithIntegrity runs the heal in the copy and checks it changed only what it declared.
func (m *Mirror) healWithIntegrity(h *HostMirror, s *host.Snapshot, script string) (code int, out string, unexpected []string, err error) {
	files, modes := host.Changes(host.Steps(s))
	var watch []string
	for p := range modes {
		watch = append(watch, p)
	}
	for _, p := range s.SUID {
		watch = append(watch, p)
	}
	sort.Strings(watch)
	before := m.fingerprint(h, watch)
	code, out, err = m.runHeal(h, script)
	if err != nil {
		return code, out, nil, err
	}
	return code, out, integrity(before, m.fingerprint(h, watch), files, modes), nil
}

// runHeal copies the heal script into the copy of the host and runs it with --apply there.
func (m *Mirror) runHeal(h *HostMirror, script string) (int, string, error) {
	if c, out := m.run(0, "exec", h.target, "true"); c != 0 {
		return 0, "", fmt.Errorf("mirror stopped before the heal: %s", out)
	}
	tmp, err := os.CreateTemp("", "sn-heal-*.sh")
	if err != nil {
		return 0, "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(script); err != nil {
		tmp.Close()
		return 0, "", err
	}
	if err := tmp.Close(); err != nil {
		return 0, "", err
	}
	if c, out := m.run(0, "cp", tmp.Name(), h.target+":/sn/heal.sh"); c != 0 {
		return 0, "", fmt.Errorf("copy heal into the mirror: %s", out)
	}
	hc, hout := m.run(2*time.Minute, "exec", h.target, "sh", "/sn/heal.sh", "--apply")
	time.Sleep(time.Second) // sshd re-reads its config on SIGHUP
	return hc, hout, nil
}

func tailOf(s string, n int) string {
	if len(s) > n {
		return "…" + s[len(s)-n:]
	}
	return s
}

func (m *Mirror) attackerImage() string {
	if m.hunter {
		return HunterImage
	}
	return AttackerImage
}

func (m *Mirror) ensureAttackerImage() error {
	if m.hunter {
		return m.ensureHunter()
	}
	return m.ensureAttacker()
}

func (m *Mirror) ensureAttacker() error {
	if c, _ := m.run(0, "image", "inspect", AttackerImage); c == 0 {
		return nil
	}
	dir, err := os.MkdirTemp("", "sn-attacker-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	trust, err := contextCA(dir, "apk")
	if err != nil {
		return err
	}
	df := "FROM " + attackerBase + "\nLABEL " + label + "\n" + trust + "RUN apk add --no-cache -q openssh-client sshpass netcat-openbsd nmap iproute2\n"
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(df), 0o600); err != nil {
		return err
	}
	if c, out := m.run(buildTimeout, append(append([]string{"build", "-q"}, buildArgs()...), "-t", AttackerImage, dir)...); c != 0 {
		return fmt.Errorf("could not build the attacker: %s", tailOf(out, 400))
	}
	return nil
}

// CloseHost removes the copy's image (containers and network go with Mirror.Close).
func (m *Mirror) CloseHost(h *HostMirror) {
	if h != nil && h.built != "" {
		m.Reset()
		m.run(0, "rmi", "-f", h.built)
	}
}

var sshOpts = []string{"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5",
	"-o", "LogLevel=ERROR"}

// withPassword logs in with a password only (as an attacker who has or guesses it).
func (m *Mirror) withPassword(h *HostMirror, user, pass, cmd string) string {
	args := []string{"exec", h.attacker, "sshpass", "-p", pass, "ssh"}
	args = append(args, sshOpts...)
	args = append(args, "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password,keyboard-interactive",
		user+"@host", cmd)
	_, out := m.run(30*time.Second, args...)
	return out
}

// withKey logs in with the attacker's planted key.
func (m *Mirror) withKey(h *HostMirror, user, cmd string) string {
	args := []string{"exec", h.attacker, "ssh", "-i", h.key, "-o", "BatchMode=yes"}
	args = append(args, sshOpts...)
	args = append(args, user+"@host", cmd)
	_, out := m.run(30*time.Second, args...)
	return out
}

func lastLine(s string) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(l[len(l)-1])
}

func isRoot(out string) bool { return lastLine(out) == "0" }

type hostAttack struct {
	rule, hole string
	try        func() (bool, string)
	health     func() (bool, string)
}

// ProveHost attacks the copy, runs the real heal script inside it, attacks again and checks the host still
// works. The heal script is the same file the real host gets.
func ProveHost(m *Mirror, s *host.Snapshot, script string) ([]*Proof, *HostMirror, error) {
	return ProveHostWith(m, s, script, nil)
}

// ProveHostWith also replays attacks the agent found before (no model): each must still show the canary
// before the heal and must not after it.
func ProveHostWith(m *Mirror, s *host.Snapshot, script string, learned []Learned) ([]*Proof, *HostMirror, error) {
	if len(learned) > 0 { // learned attacks may use any hunter tool
		m.hunter = true
		defer func() { m.hunter = false }()
	}
	h, err := m.StartHost(s)
	if err != nil {
		return nil, h, err
	}
	low, _, _ := footholds(s)
	res := "Host/" + s.Hostname
	sshAlive := func() (bool, string) {
		out := m.withKey(h, low, "echo alive")
		return lastLine(out) == "alive", "key login " + low + ": " + cut(out, 80)
	}
	var attacks []hostAttack
	if host.RootPasswordAllowed(s.SSHDOptions) {
		attacks = append(attacks, hostAttack{host.RootPasswordSSH, "root logs in over SSH with a password",
			func() (bool, string) {
				o := m.withPassword(h, "root", h.pw["root"], "id -u")
				return isRoot(o), "root password login: " + cut(o, 80)
			},
			func() (bool, string) {
				c, out := m.run(0, "exec", h.target, "/usr/sbin/sshd", "-t")
				ok, why := sshAlive()
				return c == 0 && ok, "sshd -t " + strconv.Itoa(c) + " " + cut(out, 60) + "; " + why
			}})
	}
	for _, u := range s.Users {
		if u.Password != host.PwEmpty || !host.LoginShell(u.Shell) {
			continue
		}
		name := u.Name
		attacks = append(attacks, hostAttack{host.EmptyPassword, name + " has no password",
			func() (bool, string) {
				o := m.withPassword(h, name, "", "id -u")
				_, err := strconv.Atoi(lastLine(o))
				return err == nil, "empty-password SSH login as " + name + ": " + cut(o, 80)
			}, sshAlive})
	}
	for _, r := range host.NoPasswordSudo(s) {
		mem := host.Members(s, r.Who)
		var who *host.User
		for i := range mem {
			if host.LoginShell(mem[i].Shell) && mem[i].UID != 0 {
				who = &mem[i]
				break
			}
		}
		if who == nil {
			continue
		}
		u := *who
		attacks = append(attacks, hostAttack{host.SudoNoPassword, u.Name + " becomes root with sudo, no password",
			func() (bool, string) {
				o := m.withKey(h, u.Name, "sudo -n id -u")
				return isRoot(o), "sudo -n as " + u.Name + ": " + cut(o, 80)
			},
			func() (bool, string) {
				if u.Password != host.PwSet && u.Password != host.PwUnknown {
					return false, u.Name + " has no usable password (" + u.Password + "): without NOPASSWD it cannot use sudo; give it a password first"
				}
				o := m.withKey(h, u.Name, "echo "+h.pw[u.Name]+" | sudo -S -p '' id -u")
				return isRoot(o), "sudo with " + u.Name + "'s password: " + cut(o, 60)
			}})
	}
	for _, p := range s.SUID {
		bin := host.ShellBinary(p)
		if bin == "" {
			continue
		}
		path := p
		attack := host.RootShell + fmt.Sprintf(host.ShellCommand[bin], path)
		check := "{ " + path + " --version || " + path + " --help; } >/dev/null 2>&1 && echo ok"
		if bin == "sh" || bin == "dash" || bin == "bash" {
			check = path + ` -c "echo ok"`
		}
		attacks = append(attacks, hostAttack{host.ShellSUID, path + " (setuid) starts a root shell",
			func() (bool, string) {
				o := m.withKey(h, low, attack)
				return isRoot(o), "as " + low + ": " + cut(o, 80)
			},
			func() (bool, string) {
				o := m.withKey(h, low, check)
				return lastLine(o) == "ok", path + " still runs: " + cut(o, 40)
			}})
	}
	for _, f := range s.WorldWritable {
		file := f
		line := "# securenetes mirror proof"
		if file == "/etc/passwd" {
			line = "snmirror0:x:0:0:mirror proof:/root:/bin/sh"
		}
		attacks = append(attacks, hostAttack{host.WritableSystem, "anyone rewrites " + file,
			func() (bool, string) {
				o := m.withKey(h, low, "printf '%s\\n' '"+line+"' >> "+file+" && echo WROTE")
				return lastLine(o) == "WROTE", "as " + low + " appended to " + file + ": " + cut(o, 80)
			},
			func() (bool, string) {
				o := m.withKey(h, low, "getent passwd root >/dev/null && echo ok")
				return lastLine(o) == "ok", "accounts resolve: " + cut(o, 40)
			}})
	}
	for _, l := range learned {
		l := l
		bx := box{m, h.attacker}
		attacks = append(attacks, hostAttack{"LEARNED", l.Technique + " " + l.Title + " (found by the agent before)",
			func() (bool, string) {
				out, code := bx.Run(context.Background(), l.Reproduce, 60*time.Second)
				return strings.Contains(out, h.canary), fmt.Sprintf("replay exit %d: %s", code, cut(out, 80))
			}, sshAlive})
	}
	before := make([]bool, len(attacks))
	evBefore := make([]string, len(attacks))
	for i, a := range attacks {
		before[i], evBefore[i] = a.try()
	}
	// heal: the same script the real host gets, run inside the copy; it may change only what it declares
	hc, hout, unexpected, err := m.healWithIntegrity(h, s, script)
	if err != nil {
		return nil, h, err
	}
	var proofs []*Proof
	for i, a := range attacks {
		after, evAfter := a.try()
		ok, evHealth := a.health()
		if hc != 0 {
			ok, evHealth = false, "the heal script failed in the mirror: "+tailOf(hout, 200)
		}
		evIntegrity := "integrity: only the files the heal declares changed"
		if len(unexpected) > 0 {
			ok, evIntegrity = false, "integrity FAIL: the heal changed undeclared files: "+strings.Join(unexpected, ", ")
		}
		hp := "FAIL"
		if ok {
			hp = "PASS"
		}
		ev := []string{"before: " + evBefore[i], "after: " + evAfter, "health: " + evHealth, evIntegrity, "mirror image: " + h.Image}
		for _, d := range h.Differences {
			ev = append(ev, "difference: "+d)
		}
		proofs = append(proofs, (&Proof{Target: res, Hole: a.rule + " " + a.hole, Heal: "heal.sh (" + a.rule + ")",
			AttackBefore: verdict(before[i]), AttackAfter: verdict(after), HealthAfter: hp, Evidence: ev}).seal())
	}
	return proofs, h, nil
}
