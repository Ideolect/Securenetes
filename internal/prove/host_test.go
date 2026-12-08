package prove

import (
	"os"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/host"
)

// vulnerableHost is an Ubuntu 24.04 web server with every hole the host rules know.
func vulnerableHost() *host.Snapshot {
	s := &host.Snapshot{Kind: host.Kind, Hostname: "web-01", OS: host.OS{ID: "ubuntu", VersionID: "24.04", Name: "Ubuntu 24.04.1 LTS"},
		Users: []host.User{
			{Name: "root", UID: 0, GID: 0, Home: "/root", Shell: "/bin/bash", Password: host.PwSet, Groups: []string{"root"}},
			{Name: "alice", UID: 1000, GID: 1000, Home: "/home/alice", Shell: "/bin/bash", Password: host.PwSet, Groups: []string{"alice", "sudo"}},
			{Name: "bob", UID: 1001, GID: 1001, Home: "/home/bob", Shell: "/bin/bash", Password: host.PwSet, Groups: []string{"bob", "devs"}},
			{Name: "guest", UID: 1002, GID: 1002, Home: "/home/guest", Shell: "/bin/bash", Password: host.PwEmpty, Groups: []string{"guest"}},
			{Name: "svc", UID: 998, GID: 998, Home: "/var/lib/svc", Shell: "/usr/sbin/nologin", Password: host.PwLocked, Groups: []string{"svc"}},
		},
		SSHD: []host.File{
			{Path: "/etc/ssh/sshd_config", Content: "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\nPasswordAuthentication yes\n" +
				"KbdInteractiveAuthentication no\nUsePAM yes\nSubsystem sftp /usr/lib/openssh/sftp-server\n"},
			{Path: "/etc/ssh/sshd_config.d/50-cloud.conf", Content: "PermitRootLogin yes\nPermitEmptyPasswords yes\n"},
		},
		Sudoers: []host.File{
			{Path: "/etc/sudoers", Content: "Defaults env_reset\nDefaults secure_path=\"/usr/sbin:/usr/bin:/sbin:/bin\"\n" +
				"root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n"},
			{Path: "/etc/sudoers.d/devs", Content: "%devs ALL=(ALL) NOPASSWD: ALL\n"},
		},
		SudoReadable:  true,
		SUID:          []string{"/usr/bin/find", "/usr/bin/passwd"},
		WorldWritable: []string{"/etc/passwd"},
	}
	s.SSHDOptions = host.EffectiveSSHD(s.SSHD)
	return s
}

func TestHostImageIsTheSameRelease(t *testing.T) {
	for _, c := range []struct{ id, v, img string }{{"ubuntu", "24.04", "ubuntu:24.04"}, {"debian", "12", "debian:12"},
		{"amzn", "2023", "amazonlinux:2023"}, {"rhel", "9.4", "rockylinux:9"}, {"alpine", "3.20.3", "alpine:3.20"}} {
		img, _, _, err := osImage(host.OS{ID: c.id, VersionID: c.v})
		if err != nil || img != c.img {
			t.Errorf("%s %s: %s %v", c.id, c.v, img, err)
		}
	}
	if _, _, _, err := osImage(host.OS{ID: "plan9", VersionID: "4"}); err == nil || !strings.Contains(err.Error(), "SOLUTION") {
		t.Fatal("an unknown OS must be refused, never mirrored on a different one")
	}
	if strings.Contains(setupScript(vulnerableHost(), map[string]string{"root": "canary-x"}), "SECRET") {
		t.Fatal("the mirror never carries host secrets")
	}
}

// Real host mirror: build the same host, attack it, run the real heal script in it, attack again, check health.
// Runs when SN_DOCKER_MIRROR=1 (CI job `mirror`).
func TestRealHostMirror(t *testing.T) {
	if os.Getenv("SN_DOCKER_MIRROR") != "1" {
		t.Skip("set SN_DOCKER_MIRROR=1")
	}
	m, err := New("")
	if err != nil || !m.Available() {
		t.Fatal("docker not available")
	}
	if err := m.Open(); err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	oses := []string{"ubuntu:24.04"}
	if v := os.Getenv("SN_HOST_MIRROR_OS"); v != "" { // e.g. "amzn:2023,debian:12,rocky:9,alpine:3.20"
		oses = strings.Split(v, ",")
	}
	for _, o := range oses {
		id, ver, _ := strings.Cut(o, ":")
		t.Run(o, func(t *testing.T) { proveOn(t, m, id, ver) })
	}
}

func proveOn(t *testing.T, m *Mirror, id, ver string) {
	s := vulnerableHost()
	s.OS = host.OS{ID: id, VersionID: ver}
	proofs, h, err := ProveHost(m, s, host.Script(s))
	defer m.CloseHost(h)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, p := range proofs {
		got[strings.Fields(p.Hole)[0]] = true
		t.Logf("%s: attack %s -> %s, health %s\n  %s", p.Hole, p.AttackBefore, p.AttackAfter, p.HealthAfter, strings.Join(p.Evidence, "\n  "))
		// On Alpine a setuid GNU find does not keep root (checked by hand too), so the mirror finds the
		// "hole" is not real there: the attack fails before the heal, and the proof says so instead of passing.
		if id == "alpine" && strings.HasPrefix(p.Hole, host.ShellSUID) {
			if p.AttackBefore != "BLOCKED" || p.Proven {
				t.Errorf("alpine setuid find: %+v", p)
			}
			continue
		}
		if !p.Proven {
			t.Errorf("not proven: %+v", p)
		}
	}
	for _, id := range []string{host.RootPasswordSSH, host.EmptyPassword, host.SudoNoPassword, host.ShellSUID, host.WritableSystem} {
		if !got[id] {
			t.Errorf("no proof for %s", id)
		}
	}
	if len(h.Differences) != 0 {
		t.Errorf("the mirror must be the same host: %v", h.Differences)
	}
}
