package prove

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/host"
)

// threeSegments is a small company: a web server in the DMZ (where an attacker starts), a database in the data
// segment that the web server uses, and an admin box. Nothing filters between segments.
func threeSegments() *host.Network {
	mk := func(name, cidr, gw string, listens []host.Listen, conns []host.Conn, role string, users ...host.User) *host.Snapshot {
		s := &host.Snapshot{Kind: host.Kind, Hostname: name, OS: host.OS{ID: "ubuntu", VersionID: "24.04"},
			Users: append([]host.User{{Name: "root", UID: 0, GID: 0, Home: "/root", Shell: "/bin/bash", Password: host.PwLocked,
				Groups: []string{"root"}}}, users...),
			SSHD:    []host.File{{Path: "/etc/ssh/sshd_config", Content: "PasswordAuthentication yes\nKbdInteractiveAuthentication no\nUsePAM yes\n"}},
			Sudoers: []host.File{{Path: "/etc/sudoers", Content: "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n"}}, SudoReadable: true,
			Addrs: []host.Addr{{Iface: "eth0", CIDR: cidr}}, Gateway: gw, Listens: listens, Conns: conns, Role: role,
			Firewall: &host.Firewall{Readable: true, Tools: []string{"nft"}}}
		s.SSHDOptions = host.EffectiveSSHD(s.SSHD)
		return s
	}
	user := func(n string, uid int) host.User {
		return host.User{Name: n, UID: uid, GID: uid, Home: "/home/" + n, Shell: "/bin/bash", Password: host.PwSet, Groups: []string{n}}
	}
	web := mk("web", "10.77.1.10/24", "10.77.1.1", []host.Listen{{Addr: "0.0.0.0", Port: 22}, {Addr: "0.0.0.0", Port: 80}},
		[]host.Conn{{Local: "10.77.1.10:40000", Remote: "10.77.2.20:5432"}}, host.RoleFoothold, user("deploy", 1000), user("alice", 1001))
	db := mk("db", "10.77.2.20/24", "10.77.2.1", []host.Listen{{Addr: "0.0.0.0", Port: 22}, {Addr: "0.0.0.0", Port: 5432},
		{Addr: "127.0.0.1", Port: 6379}}, []host.Conn{{Local: "10.77.2.20:5432", Remote: "10.77.1.10:40000"}}, "", user("deploy", 1000))
	admin := mk("admin", "10.77.3.30/24", "10.77.3.1", []host.Listen{{Addr: "0.0.0.0", Port: 22}},
		[]host.Conn{{Local: "10.77.3.30:50000", Remote: "10.77.2.20:22"}}, host.RoleAdmin, user("ops", 1000))
	return host.BuildNetwork([]*host.Snapshot{web, db, admin}, []string{"web.snhost.json", "db.snhost.json", "admin.snhost.json"})
}

func TestFreeAddressesAvoidHosts(t *testing.T) {
	n := threeSegments()
	addrs, err := free(n.Segments[0], map[netip.Addr]bool{}, 3)
	if err != nil || addrs[0].String() != "10.77.1.254" || addrs[2].String() != "10.77.1.252" {
		t.Fatalf("%v %v", addrs, err)
	}
	if _, err := free(netip.MustParsePrefix("10.0.0.0/30"), map[netip.Addr]bool{}, 3); err == nil {
		t.Fatal("a /30 has no room for router, bridge and attacker")
	}
}

// Real network mirror: three segments with the same subnets and addresses; attack across segments, run each
// host's real network heal script in its copy, attack again, check the flows the business uses still work.
// Runs when SN_DOCKER_MIRROR=1 (CI job `mirror`).
func TestRealNetworkMirror(t *testing.T) {
	if os.Getenv("SN_DOCKER_MIRROR") != "1" {
		t.Skip("set SN_DOCKER_MIRROR=1")
	}
	m, err := New("")
	if err != nil || !m.Available() {
		t.Fatal("docker not available")
	}
	n := threeSegments()
	proofs, nm, err := ProveNetwork(m, n)
	defer nm.Close(m)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, p := range proofs {
		t.Logf("%s %s: attack %s -> %s, health %s\n  %s", p.Target, p.Hole, p.AttackBefore, p.AttackAfter, p.HealthAfter,
			strings.Join(p.Evidence, "\n  "))
		got[p.Target+" "+strings.Fields(p.Hole)[0]] = true
		if !p.Proven {
			t.Errorf("not proven: %s %s", p.Target, p.Hole)
		}
	}
	for _, want := range []string{"Host/db NET002", "Host/db NET001", "Host/web NET001", "Host/admin NET001"} {
		if !got[want] {
			t.Errorf("no proof for %s", want)
		}
	}
	var lateral bool
	for _, p := range proofs {
		if p.Target == "Host/db" && strings.HasPrefix(p.Hole, "NET001") && strings.Contains(p.Evidence[0], "reused account deploy: 1000") {
			lateral = true
		}
	}
	if !lateral {
		t.Error("the reused deploy password must log in to the database host before the heal")
	}
}
