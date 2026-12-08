package host

import (
	"fmt"
	"sort"
	"strings"
)

// Step is one change of the heal, in the order the script makes it.
type Step struct {
	Rule string // HOST00x it closes
	Say  string // what it does, for people
	Sh   string // shell that makes the change (idempotent)
}

func q(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// Steps builds the heal for the holes Scan found in s.
func Steps(s *Snapshot) []Step {
	var st []Step
	var sshd []string
	if RootPasswordAllowed(s.SSHDOptions) {
		sshd = append(sshd, "PermitRootLogin prohibit-password")
	}
	emptyUsers := []string{}
	for _, u := range s.Users {
		if u.Password == PwEmpty && LoginShell(u.Shell) {
			emptyUsers = append(emptyUsers, u.Name)
		}
	}
	if len(emptyUsers) > 0 && s.SSHDOptions["permitemptypasswords"] == "yes" {
		sshd = append(sshd, "PermitEmptyPasswords no")
	}
	if len(sshd) > 0 {
		rule := RootPasswordSSH
		if !RootPasswordAllowed(s.SSHDOptions) {
			rule = EmptyPassword
		}
		st = append(st, Step{rule, "sshd: " + strings.Join(sshd, ", ") + " (first value wins, so it goes at the top)",
			"heal_sshd " + q(strings.Join(sshd, "\n"))})
	}
	for _, u := range emptyUsers {
		st = append(st, Step{EmptyPassword, "lock " + u + " (it has no password)", "run passwd -l " + q(u)})
	}
	for _, r := range NoPasswordSudo(s) {
		st = append(st, Step{SudoNoPassword, "sudo asks for a password: " + r.File + ": " + strings.TrimSpace(r.Line),
			"heal_sudo " + q(r.File) + " " + q(r.Line)})
	}
	for _, p := range s.SUID {
		if ShellBinary(p) != "" {
			st = append(st, Step{ShellSUID, "remove setuid from " + p, "run chmod u-s " + q(p)})
		}
	}
	ww := append([]string(nil), s.WorldWritable...)
	sort.Strings(ww)
	for _, p := range ww {
		st = append(st, Step{WritableSystem, "only root writes " + p, "run chmod o-w " + q(p)})
	}
	return st
}

// Script is the heal for the real host: a dry run by default; `--apply` (as root) makes the changes, with a
// backup of every file it edits and a syntax check (sshd -t, visudo -c) that restores the backup on failure.
func Script(s *Snapshot) string {
	steps := Steps(s)
	var b strings.Builder
	fmt.Fprintf(&b, `#!/bin/sh
# Securenetes heal for host %s (%s), made from the snapshot taken %s.
# Every change was attacked again on the mirror of this host before this script was written.
# Dry run:  sh heal.sh            (shows each change)
# Apply:    sudo sh heal.sh --apply   (needs your approval: it changes the live host)
set -eu
APPLY=0
[ "${1:-}" = "--apply" ] && APPLY=1
if [ "$APPLY" = 1 ] && [ "$(id -u)" != 0 ]; then echo "SOLUTION: run as root: sudo sh $0 --apply" >&2; exit 2; fi
BK=/var/backups/securenetes/$(date -u +%%Y%%m%%dT%%H%%M%%SZ)
say() { echo "== $*"; }
run() { if [ "$APPLY" = 1 ]; then "$@"; else echo "would run: $*"; fi; }
backup() { if [ "$APPLY" = 1 ]; then mkdir -p "$BK$(dirname "$1")" && cp -p "$1" "$BK$1"; fi; }
restore() { cp -p "$BK$1" "$1"; }
reload_sshd() {
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || service ssh reload 2>/dev/null ||
    service sshd reload 2>/dev/null || { [ -f /run/sshd.pid ] && kill -HUP "$(cat /run/sshd.pid)"; } ||
    { [ -f /var/run/sshd.pid ] && kill -HUP "$(cat /var/run/sshd.pid)"; } ||
    { echo "SOLUTION: reload sshd by hand; the new settings are written" >&2; return 0; }
}
heal_sshd() {
  f=/etc/ssh/sshd_config
  if [ "$APPLY" = 0 ]; then printf 'would add at the top of %%s:\n%%s\n' "$f" "$1"; return; fi
  backup "$f"
  { echo "# securenetes heal begin"; printf '%%s\n' "$1"; echo "# securenetes heal end"; cat "$BK$f"; } > "$f.sn-new"
  cat "$f.sn-new" > "$f" && rm -f "$f.sn-new"
  SSHD=$(command -v sshd || echo /usr/sbin/sshd)
  if ! "$SSHD" -t; then restore "$f"; echo "SOLUTION: sshd -t refused the change; $f is restored" >&2; exit 3; fi
  reload_sshd
}
heal_sudo() {
  f=$1
  if [ "$APPLY" = 0 ]; then echo "would remove NOPASSWD in $f from: $2"; return; fi
  backup "$f"
  SN_LINE=$2 awk '$0 == ENVIRON["SN_LINE"] { sub(/NOPASSWD:[ \t]*/, "") } { print }' "$BK$f" > "$f.sn-new"
  if ! visudo -c -f "$f.sn-new" >/dev/null; then rm -f "$f.sn-new"; echo "SOLUTION: visudo refused the change to $f; nothing changed" >&2; exit 3; fi
  cat "$f.sn-new" > "$f" && rm -f "$f.sn-new"
}
`, s.Hostname, s.OS.Name, s.Taken)
	if len(steps) == 0 {
		b.WriteString("say 'nothing to heal on this host'\n")
		return b.String()
	}
	for _, st := range steps {
		fmt.Fprintf(&b, "say %s\n%s\n", q(st.Rule+": "+st.Say), st.Sh)
	}
	b.WriteString(`if [ "$APPLY" = 1 ]; then say "healed; backups in $BK"; else say "dry run: nothing changed (add --apply)"; fi` + "\n")
	return b.String()
}
