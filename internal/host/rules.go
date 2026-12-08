package host

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/mzpworkspace/securenetes/internal/rules"
)

// Rule IDs for Linux hosts, with the ATT&CK technique each one opens.
const (
	RootPasswordSSH = "HOST001" // T1021.004 SSH + T1110 brute force: root logs in with a password
	EmptyPassword   = "HOST002" // T1078.003 local accounts: an account with no password
	SudoNoPassword  = "HOST003" // T1548.003 sudo: a user becomes root without a password
	ShellSUID       = "HOST004" // T1548.001 setuid: a setuid-root binary that starts a root shell
	WritableSystem  = "HOST005" // T1222.002 / T1136.001: anyone can rewrite a file that decides who is root
)

// Technique of each rule (also the heal plan in the intel catalog, hosts.yaml).
var Technique = map[string]string{RootPasswordSSH: "T1021.004", EmptyPassword: "T1078.003",
	SudoNoPassword: "T1548.003", ShellSUID: "T1548.001", WritableSystem: "T1222.002"}

// RootShell picks a shell that keeps root when started from a setuid parent: bash or dash with -p, or
// busybox sh (which does not drop it and has no -p). It runs first in every setuid attack.
const RootShell = `S=/bin/sh; P=; for c in /bin/bash /usr/bin/bash /bin/dash /usr/bin/dash; do ` +
	`if [ -x "$c" ]; then S=$c; P=-p; break; fi; done; `

// ShellCommand is how a setuid copy of each binary starts a root shell (GTFOBins), after RootShell.
// %s is the binary's path. Only binaries listed here are reported, so every report can be proven in the mirror.
var ShellCommand = map[string]string{
	"bash":    `%s -p -c "id -u"`,
	"dash":    `%s -p -c "id -u"`,
	"sh":      `%s $P -c "id -u"`,
	"find":    `%s /etc/hostname -exec $S $P -c "id -u" \;`,
	"env":     `%s $S $P -c "id -u"`,
	"nice":    `%s $S $P -c "id -u"`,
	"ionice":  `%s $S $P -c "id -u"`,
	"stdbuf":  `%s -i0 $S $P -c "id -u"`,
	"timeout": `%s 7 $S $P -c "id -u"`,
	"taskset": `%s 1 $S $P -c "id -u"`,
	"flock":   `%s -u / $S $P -c "id -u"`,
	"xargs":   `%s -a /dev/null $S $P -c "id -u"`,
	"python3": `%s -c 'import os; os.execl("/bin/sh", "sh", "-p", "-c", "id -u")'`,
	"python":  `%s -c 'import os; os.execl("/bin/sh", "sh", "-p", "-c", "id -u")'`,
	"perl":    `%s -e 'exec "/bin/sh", "-p", "-c", "id -u"'`,
}

// Package that ships each binary, so the mirror can install it when the base image lacks it.
var Package = map[string]string{"find": "findutils", "xargs": "findutils", "python3": "python3", "python": "python3",
	"perl": "perl", "bash": "bash", "flock": "util-linux", "taskset": "util-linux", "ionice": "util-linux"}

// ShellBinary reports the GTFOBins name of a setuid path, or "".
func ShellBinary(p string) string {
	b := path.Base(p)
	if _, ok := ShellCommand[b]; ok {
		return b
	}
	if strings.HasPrefix(b, "python3.") {
		return "python3"
	}
	return ""
}

// SudoRule is one sudoers line that gives root without a password.
type SudoRule struct {
	File, Line, Who string
}

// NoPasswordSudo finds sudoers lines "who host=(runas) NOPASSWD: ALL" for anyone but root.
func NoPasswordSudo(s *Snapshot) []SudoRule {
	var out []SudoRule
	for _, f := range s.Sudoers {
		for _, raw := range strings.Split(f.Content, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "Defaults") ||
				strings.HasSuffix(strings.Fields(line + " x")[0], "_Alias") {
				continue
			}
			i := strings.Index(line, "NOPASSWD:")
			if i < 0 {
				continue
			}
			cmds := strings.TrimSpace(line[i+len("NOPASSWD:"):])
			if cmds != "ALL" {
				continue
			}
			who := strings.Fields(line)[0]
			if who == "root" {
				continue
			}
			out = append(out, SudoRule{File: f.Path, Line: raw, Who: who})
		}
	}
	return out
}

// Members of a sudoers principal: a user, or %group.
func Members(s *Snapshot, who string) []User {
	var out []User
	for _, u := range s.Users {
		if strings.HasPrefix(who, "%") {
			if contains(u.Groups, who[1:]) {
				out = append(out, u)
			}
		} else if u.Name == who {
			out = append(out, u)
		}
	}
	return out
}

// RootPasswordAllowed: root may log in over SSH with a password (OpenSSH defaults: prohibit-password, password auth yes).
func RootPasswordAllowed(o Options) bool {
	prl := o["permitrootlogin"]
	if prl == "" {
		prl = "prohibit-password"
	}
	pa := o["passwordauthentication"]
	kbd := o["kbdinteractiveauthentication"]
	if kbd == "" {
		kbd = o["challengeresponseauthentication"]
	}
	return prl == "yes" && (pa != "no" || kbd == "yes")
}

// Scan finds the holes in one snapshot. src is the snapshot's file (for reports).
func Scan(s *Snapshot, src string) []rules.Finding {
	res := "Host/" + s.Hostname
	var out []rules.Finding
	add := func(id, title, sev, detail, sol string) {
		out = append(out, rules.Finding{RuleID: id, Title: title + " (" + Technique[id] + ")", Severity: sev,
			Resource: res, Detail: detail, Fixable: true, Solution: sol, Source: src})
	}
	if RootPasswordAllowed(s.SSHDOptions) {
		root := "unknown"
		for _, u := range s.Users {
			if u.UID == 0 && u.Name == "root" {
				root = u.Password
			}
		}
		sev := "critical"
		if root == PwLocked {
			sev = "medium" // the setting is open, but root has no password to guess today
		}
		add(RootPasswordSSH, "SSH lets root log in with a password", sev,
			fmt.Sprintf("PermitRootLogin yes with password login on; root password: %s", root),
			"Set PermitRootLogin prohibit-password at the top of sshd_config, check with sshd -t, reload sshd.")
	}
	emptyOK := s.SSHDOptions["permitemptypasswords"] == "yes"
	for _, u := range s.Users {
		if u.Password != PwEmpty || !LoginShell(u.Shell) {
			continue
		}
		sev, how := "high", "at the console and with su"
		if emptyOK {
			sev, how = "critical", "over SSH (PermitEmptyPasswords yes), at the console and with su"
		}
		add(EmptyPassword, "Account without a password", sev, fmt.Sprintf("%s (uid %d) logs in %s", u.Name, u.UID, how),
			"Lock the account (passwd -l "+u.Name+") and set PermitEmptyPasswords no.")
	}
	for _, r := range NoPasswordSudo(s) {
		add(SudoNoPassword, "sudo gives root without a password", "high",
			fmt.Sprintf("%s: %s", r.File, strings.TrimSpace(r.Line)),
			"Remove NOPASSWD from the line (sudo asks for the user's password); check with visudo -c.")
	}
	for _, p := range s.SUID {
		if b := ShellBinary(p); b != "" {
			add(ShellSUID, "Setuid binary starts a root shell", "high",
				fmt.Sprintf("%s is setuid root (%s)", p, b), "chmod u-s "+p)
		}
	}
	ww := append([]string(nil), s.WorldWritable...)
	sort.Strings(ww)
	for _, p := range ww {
		add(WritableSystem, "Anyone can rewrite a system file", "critical", p+" is world-writable", "chmod o-w "+p)
	}
	return out
}
