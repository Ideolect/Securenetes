package host

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const fibTrie = `Main:
  +-- 0.0.0.0/0 3 0 4
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 10.0.1.0/24 2 0 2
        +-- 10.0.1.0/28 2 0 2
           |-- 10.0.1.0
              /24 link UNICAST
           |-- 10.0.1.5
              /32 host LOCAL
        |-- 10.0.1.255
           /32 link BROADCAST
     +-- 127.0.0.0/8 2 0 2
        |-- 127.0.0.1
           /32 host LOCAL
Local:
  +-- 10.0.1.0/24 2 0 2
     |-- 10.0.1.5
        /32 host LOCAL
`

const procRoute = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
	"eth0\t00000000\t0101000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" +
	"eth0\t0001000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"

const procTCP = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
	"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1\n" +
	"   1: 0100007F:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1\n" +
	"   2: 0501000A:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3 1\n" +
	"   3: 0501000A:1538 0A02000A:9C40 01 00000000:00000000 00:00000000 00000000     0        0 4 1\n"

const procTCP6 = "  sl  local_address                         remote_address                        st\n" +
	"   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 0\n"

func TestProcParsing(t *testing.T) {
	local := ParseLocalAddrs(fibTrie)
	if len(local) != 1 || local[0].String() != "10.0.1.5" {
		t.Fatalf("local %v (loopback and broadcast are not addresses)", local)
	}
	conn, gw := ParseRoutes(procRoute)
	if gw != "10.0.1.1" || len(conn) != 1 || conn[0].prefix.String() != "10.0.1.0/24" {
		t.Fatalf("routes %v gw %s", conn, gw)
	}
	addrs := Addresses(local, conn)
	if len(addrs) != 1 || addrs[0] != (Addr{Iface: "eth0", CIDR: "10.0.1.5/24"}) {
		t.Fatalf("addrs %v", addrs)
	}
	l4, c4 := ParseTCP(procTCP, false)
	l6, _ := ParseTCP(procTCP6, true)
	got := dedupeListens(append(l4, l6...))
	want := []Listen{{"0.0.0.0", 22}, {"::", 443}, {"10.0.1.5", 5432}, {"127.0.0.1", 6379}}
	if len(got) != len(want) {
		t.Fatalf("listens %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("listens %v, want %v", got, want)
		}
	}
	if len(c4) != 1 || c4[0] != (Conn{Local: "10.0.1.5:5432", Remote: "10.0.2.10:40000"}) {
		t.Fatalf("conns %v", c4)
	}
}

func TestCollectReadsTheNetworkFromProc(t *testing.T) {
	r := FakeRoot(t)
	for p, body := range map[string]string{"proc/net/fib_trie": fibTrie, "proc/net/route": procRoute, "proc/net/tcp": procTCP} {
		full := filepath.Join(r, p)
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s, err := Collect(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Addrs) != 1 || s.Gateway != "10.0.1.1" || len(s.Listens) != 3 || len(s.Conns) != 1 || s.Firewall == nil ||
		s.Firewall.Readable || !strings.Contains(s.Firewall.Why, "read only on the host itself") {
		t.Fatalf("network part %+v %+v", s.Addrs, s.Firewall)
	}
	if err := Validate(s); err != nil {
		t.Fatal(err)
	}
}

func net3() *Network {
	mk := func(name, cidr string, role string, l []Listen, c []Conn) *Snapshot {
		return &Snapshot{Kind: Kind, Hostname: name, Addrs: []Addr{{Iface: "eth0", CIDR: cidr}}, Listens: l, Conns: c, Role: role,
			Firewall: &Firewall{Readable: true, Tools: []string{"nft"}}, SSHDOptions: Options{}}
	}
	web := mk("web", "10.77.1.10/24", RoleFoothold, []Listen{{"0.0.0.0", 22}, {"0.0.0.0", 80}},
		[]Conn{{"10.77.1.10:40000", "10.77.2.20:5432"}})
	db := mk("db", "10.77.2.20/24", "", []Listen{{"0.0.0.0", 22}, {"0.0.0.0", 5432}, {"127.0.0.1", 6379}}, nil)
	admin := mk("admin", "10.77.3.30/24", RoleAdmin, []Listen{{"0.0.0.0", 22}}, nil)
	return BuildNetwork([]*Snapshot{web, db, admin}, []string{"w", "d", "a"})
}

func TestNetworkRulesAndPlan(t *testing.T) {
	n := net3()
	got := map[string]int{}
	for _, f := range ScanNetwork(n) {
		got[f.Resource+" "+f.RuleID]++
		if strings.Contains(f.Detail, ":6379") {
			t.Fatal("a loopback listener is not reachable from anywhere")
		}
	}
	want := map[string]int{"Host/web NET001": 1, "Host/web NET003": 1, "Host/db NET001": 1, "Host/db NET002": 1, "Host/admin NET001": 1}
	if len(got) != len(want) {
		t.Fatalf("findings %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("findings %v, want %v", got, want)
		}
	}
	var db *Snapshot
	for _, s := range n.Hosts {
		if s.Hostname == "db" {
			db = s
		}
	}
	plan := n.FirewallPlan(db)
	if len(plan) != 2 || strings.Join(plan[0].Sources, ",") != "10.77.2.0/24,10.77.3.30" ||
		strings.Join(plan[1].Sources, ",") != "10.77.1.10,10.77.2.0/24" {
		t.Fatalf("plan %+v (SSH: own segment + admin; PostgreSQL: own segment + the web server that uses it)", plan)
	}
	one := BuildNetwork(n.Hosts[:1], []string{"w"})
	if len(ScanNetwork(one)) != 0 {
		t.Fatal("with one segment there is nothing between segments to judge")
	}
	db.Firewall = &Firewall{Readable: true, Kind: "iptables", Rules: "*filter\n:INPUT DROP [0:0]\nCOMMIT\n", Tools: []string{"iptables"}}
	for _, f := range ScanNetwork(n) {
		if f.Resource == "Host/db" {
			t.Fatal("a default-deny host is judged in the mirror, not flagged from its open sockets")
		}
	}
}

func TestFirewallScriptParsesAndDryRuns(t *testing.T) {
	n := net3()
	script := FirewallScript(n, n.Hosts[1])
	for _, w := range []string{"tcp dport 5432 ip saddr { 10.77.1.10, 10.77.2.0/24 } accept", "tcp dport 5432 drop",
		"iptables -A SECURENETES -p tcp --dport 22 -s 10.77.3.30 -j RETURN"} {
		if !strings.Contains(script, w) {
			t.Errorf("script lacks %q", w)
		}
	}
	p := filepath.Join(t.TempDir(), "heal-net.sh")
	_ = os.WriteFile(p, []byte(script), 0o700)
	if out, err := exec.Command("sh", "-n", p).CombinedOutput(); err != nil {
		t.Fatalf("does not parse: %s", out)
	}
	out, _ := exec.Command("sh", p).CombinedOutput()
	if !strings.Contains(string(out), "allow 10.77.1.10, 10.77.2.0/24") ||
		(!strings.Contains(string(out), "dry run: nothing changed") && !strings.Contains(string(out), "install nftables")) {
		t.Fatalf("dry run:\n%s", out)
	}
	if !strings.Contains(FirewallScript(BuildNetwork(n.Hosts[:1], []string{"w"}), n.Hosts[0]), "nothing to heal") {
		t.Fatal("one segment: nothing to heal")
	}
}

func TestValidateRefusesHostileNetworkData(t *testing.T) {
	base := func() *Snapshot {
		s := &Snapshot{Kind: Kind, Hostname: "h", Addrs: []Addr{{Iface: "eth0", CIDR: "10.0.0.5/24"}},
			Listens: []Listen{{"0.0.0.0", 22}}, Conns: []Conn{{"10.0.0.5:22", "10.0.1.9:40000"}}}
		return s
	}
	if err := Validate(base()); err != nil {
		t.Fatal(err)
	}
	for name, spoil := range map[string]func(*Snapshot){
		"shell in iface":  func(s *Snapshot) { s.Addrs[0].Iface = "eth0;id" },
		"bad cidr":        func(s *Snapshot) { s.Addrs[0].CIDR = "10.0.0.5/24 ; reboot" },
		"ipv6 address":    func(s *Snapshot) { s.Addrs[0].CIDR = "fe80::1/64" },
		"port 0":          func(s *Snapshot) { s.Listens[0].Port = 0 },
		"port too big":    func(s *Snapshot) { s.Listens[0].Port = 70000 },
		"bad bind":        func(s *Snapshot) { s.Listens[0].Addr = "$(id)" },
		"bad conn":        func(s *Snapshot) { s.Conns[0].Remote = "10.0.1.9:0" },
		"odd role":        func(s *Snapshot) { s.Role = "root" },
		"odd gateway":     func(s *Snapshot) { s.Gateway = "10.0.0.1;id" },
		"odd firewall":    func(s *Snapshot) { s.Firewall = &Firewall{Kind: "pf"} },
		"firewall tool":   func(s *Snapshot) { s.Firewall = &Firewall{Tools: []string{"sh"}} },
		"too many listen": func(s *Snapshot) { s.Listens = make([]Listen, maxListens+1) },
	} {
		s := base()
		spoil(s)
		if err := Validate(s); err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
	if _, err := netip.ParsePrefix(base().Addrs[0].CIDR); err != nil {
		t.Fatal(err)
	}
}
