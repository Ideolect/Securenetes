package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/mzpworkspace/securenetes/internal/host"
)

// cmdCollect reads a live system without changing it, so the packs and the mirror can work on a copy.
func cmdCollect(c *ctx, args []string) (int, error) {
	if len(args) > 0 && args[0] == "aws" {
		return collectAWS(c, args[1:])
	}
	o, err := parse(spec{strs: map[string]string{"root": "/", "out": ".", "role": ""}, minPos: 1,
		usage: "securenetes collect host [--root /] [--out DIR] [--role foothold|admin]"}, args, nil)
	if err != nil {
		return 0, err
	}
	if len(o.pos) != 1 || o.pos[0] != "host" {
		return 0, refuse("run `securenetes collect host` on a Linux host, or `securenetes collect aws` with AWS credentials.",
			fmt.Sprintf("unknown collector %q", o.pos[0]))
	}
	s, err := host.Collect(o.str("root"))
	if err != nil {
		return 0, err
	}
	s.Role = o.str("role")
	if err := host.Validate(s); err != nil {
		return 0, refuse("use --role foothold (where an attacker starts) or --role admin (where admins connect from).", err.Error())
	}
	if err := os.MkdirAll(o.str("out"), 0o700); err != nil {
		return 0, err
	}
	dest := filepath.Join(o.str("out"), s.Hostname+host.Suffix)
	if err := host.Save(s, dest); err != nil {
		return 0, err
	}
	holes := host.Scan(s, dest)
	fmt.Fprintf(c.stdout, "SOLUTION: copy %s to where you run Securenetes, then `securenetes prove %s` tests the heal "+
		"on a same-OS mirror of this host.\n", dest, dest)
	fmt.Fprintf(c.stdout, "  read only: nothing on this host changed; no password hash or key is in the snapshot (mode 0600)\n")
	fmt.Fprintf(c.stdout, "  %s, %d accounts, %d SSH files, %d setuid files; %d holes\n", s.OS.Name, len(s.Users), len(s.SSHD),
		len(s.SUID), len(holes))
	fw := "not read"
	if s.Firewall != nil && s.Firewall.Readable {
		fw = s.Firewall.Kind
		if fw == "" {
			fw = "none"
		}
	}
	fmt.Fprintf(c.stdout, "  network: %d addresses, %d listening sockets, %d live flows, firewall %s; collect every host "+
		"into one folder so the mirror rebuilds the network between them\n", len(s.Addrs), len(s.Listens), len(s.Conns), fw)
	if !s.SudoReadable {
		fmt.Fprintln(c.stdout, "  sudo rules and password states were not readable: run as root to see them")
	}
	return exitOK, nil
}
