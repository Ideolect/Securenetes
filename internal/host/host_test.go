package host

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// FakeRoot writes a small Ubuntu 24.04 host with every hole the host rules know, for tests and the mirror test.
func FakeRoot(t *testing.T) string {
	t.Helper()
	r := t.TempDir()
	w := func(p, body string, mode os.FileMode) {
		full := filepath.Join(r, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(full, mode); err != nil {
			t.Fatal(err)
		}
	}
	w("etc/hostname", "web-01\n", 0o644)
	w("etc/os-release", "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n", 0o644)
	w("etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"+
		"alice:x:1000:1000:Alice:/home/alice:/bin/bash\nbob:x:1001:1001:Bob:/home/bob:/bin/bash\n"+
		"guest:x:1002:1002:Guest:/home/guest:/bin/bash\nsvc:x:998:998::/var/lib/svc:/usr/sbin/nologin\n", 0o666)
	w("etc/shadow", "root:$6$SECRETHASHROOT:19000:0:99999:7:::\ndaemon:*:19000:0:99999:7:::\n"+
		"alice:$6$SECRETHASHALICE:19000:0:99999:7:::\nbob:$6$SECRETHASHBOB:19000:0:99999:7:::\n"+
		"guest::19000:0:99999:7:::\nsvc:!:19000::::::\n", 0o640)
	w("etc/group", "root:x:0:\nsudo:x:27:alice\ndevs:x:2000:bob\nalice:x:1000:\nbob:x:1001:\nguest:x:1002:\nsvc:x:998:\n", 0o644)
	w("etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\nPasswordAuthentication yes\n"+
		"KbdInteractiveAuthentication no\nUsePAM yes\nSubsystem sftp /usr/lib/openssh/sftp-server\n"+
		"Match User backup\n  PermitRootLogin yes\n", 0o644)
	w("etc/ssh/sshd_config.d/50-cloud.conf", "PermitRootLogin yes\nPermitEmptyPasswords yes\n", 0o644)
	w("etc/sudoers", "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n#includedir /etc/sudoers.d\n", 0o440)
	w("etc/sudoers.d/devs", "%devs ALL=(ALL) NOPASSWD: ALL\n", 0o440)
	w("etc/sudoers.d/deploy", "alice ALL=(root) NOPASSWD: /usr/bin/systemctl restart web\n", 0o440)
	w("etc/sudoers.d/README.txt", "bob ALL=(ALL) NOPASSWD: ALL\n", 0o440) // sudo skips names with a dot
	w("usr/bin/find", "#!/bin/sh\n", 0o755|os.ModeSetuid)
	w("usr/bin/passwd", "#!/bin/sh\n", 0o755|os.ModeSetuid) // setuid by design: not a shell
	return r
}

func TestCollectReadsWithoutSecrets(t *testing.T) {
	r := FakeRoot(t)
	s, err := Collect(r)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "web-01"+Suffix)
	if err := Save(s, p); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), "SECRETHASH") || strings.Contains(string(raw), "$6$") {
		t.Fatal("a snapshot must never hold password hashes")
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot mode %v, want 0600", fi.Mode().Perm())
	}
	back, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if back.Hostname != "web-01" || back.OS.ID != "ubuntu" || back.OS.VersionID != "24.04" {
		t.Fatalf("host: %+v", back.OS)
	}
	state := map[string]string{}
	for _, u := range back.Users {
		state[u.Name] = u.Password
	}
	if state["root"] != PwSet || state["guest"] != PwEmpty || state["svc"] != PwLocked || state["daemon"] != PwLocked {
		t.Fatalf("password states %v", state)
	}
	// sshd: the Include comes first, so its PermitRootLogin yes wins over the later "no"; Match is left out
	if back.SSHDOptions["permitrootlogin"] != "yes" || back.SSHDOptions["permitemptypasswords"] != "yes" || len(back.SSHD) != 2 {
		t.Fatalf("sshd %v (%d files)", back.SSHDOptions, len(back.SSHD))
	}
	if len(back.Sudoers) != 3 || !back.SudoReadable {
		t.Fatalf("sudoers %d (README.txt must be skipped like sudo does)", len(back.Sudoers))
	}
	if strings.Join(back.SUID, ",") != "/usr/bin/find,/usr/bin/passwd" || strings.Join(back.WorldWritable, ",") != "/etc/passwd" {
		t.Fatalf("suid %v writable %v", back.SUID, back.WorldWritable)
	}
}

func TestScanFindsEveryHole(t *testing.T) {
	s, err := Collect(FakeRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range Scan(s, "web-01"+Suffix) {
		got[f.RuleID] += f.Detail + "|"
		if !strings.Contains(f.Title, Technique[f.RuleID]) || f.Resource != "Host/web-01" {
			t.Fatalf("finding %+v", f)
		}
	}
	for id, want := range map[string]string{RootPasswordSSH: "root password: set", EmptyPassword: "guest (uid 1002) logs in over SSH",
		SudoNoPassword: "%devs ALL=(ALL) NOPASSWD: ALL", ShellSUID: "/usr/bin/find", WritableSystem: "/etc/passwd"} {
		if !strings.Contains(got[id], want) {
			t.Errorf("%s: got %q, want %q", id, got[id], want)
		}
	}
	if strings.Contains(got[SudoNoPassword], "systemctl") || strings.Contains(got[ShellSUID], "passwd") {
		t.Fatal("a NOPASSWD rule for one command and a setuid passwd are not holes")
	}
}

func TestHealScriptDryRunChangesNothing(t *testing.T) {
	s, err := Collect(FakeRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	script := Script(s)
	for _, want := range []string{"PermitRootLogin prohibit-password", "PermitEmptyPasswords no", "passwd -l 'guest'",
		"heal_sudo '/etc/sudoers.d/devs'", "chmod u-s '/usr/bin/find'", "chmod o-w '/etc/passwd'"} {
		if !strings.Contains(script, want) {
			t.Errorf("heal script lacks %q", want)
		}
	}
	p := filepath.Join(t.TempDir(), "heal.sh")
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sh", "-n", p).CombinedOutput(); err != nil {
		t.Fatalf("heal script does not parse: %s", out)
	}
	out, err := exec.Command("sh", p).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "dry run: nothing changed") || !strings.Contains(string(out), "would run: chmod u-s /usr/bin/find") {
		t.Fatalf("dry run: %v\n%s", err, out)
	}
	clean := &Snapshot{Kind: Kind, Hostname: "ok", SSHDOptions: Options{}}
	if !strings.Contains(Script(clean), "nothing to heal") || len(Scan(clean, "")) != 0 {
		t.Fatal("a clean host has nothing to heal")
	}
}

func TestLoadRefusesOtherJSON(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x"+Suffix)
	_ = os.WriteFile(p, []byte(`{"kind":"something-else"}`), 0o600)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "SOLUTION") {
		t.Fatal("not a snapshot must be refused with a solution", err)
	}
}

func TestValidateRefusesAHostileSnapshot(t *testing.T) {
	s, err := Collect(FakeRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(s); err != nil {
		t.Fatalf("a collected snapshot is valid: %v", err)
	}
	for name, spoil := range map[string]func(*Snapshot){
		"path traversal":    func(s *Snapshot) { s.SSHD[0].Path = "/etc/ssh/../../root/.ssh/authorized_keys" },
		"outside /etc/ssh":  func(s *Snapshot) { s.SSHD[0].Path = "/etc/cron.d/x" },
		"sudoers elsewhere": func(s *Snapshot) { s.Sudoers[0].Path = "/etc/profile" },
		"shell in hostname": func(s *Snapshot) { s.Hostname = "web;rm -rf /" },
		"shell in setuid":   func(s *Snapshot) { s.SUID = []string{"/usr/bin/find;id"} },
		"any writable file": func(s *Snapshot) { s.WorldWritable = []string{"/root/.bashrc"} },
		"odd account":       func(s *Snapshot) { s.Users[0].Name = "root'x" },
		"odd password":      func(s *Snapshot) { s.Users[0].Password = "$6$hash" },
	} {
		c := *s
		c.SSHD = append([]File(nil), s.SSHD...)
		c.Sudoers = append([]File(nil), s.Sudoers...)
		c.Users = append([]User(nil), s.Users...)
		spoil(&c)
		if err := Validate(&c); err == nil || !strings.Contains(err.Error(), "SOLUTION") {
			t.Errorf("%s: must be refused, got %v", name, err)
		}
	}
}
