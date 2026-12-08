package host

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Bounds for the network part of a snapshot.
const (
	maxAddrs    = 64
	maxListens  = 512
	maxConns    = 2000
	maxFirewall = 512 << 10
)

// Addr is one IPv4 address of the host with its connected prefix, e.g. 10.0.1.5/24 on eth0.
type Addr struct {
	Iface string `json:"iface"`
	CIDR  string `json:"cidr"`
}

// Listen is one listening TCP socket: the bound address ("0.0.0.0" and "::" mean every address) and port.
type Listen struct {
	Addr string `json:"addr"`
	Port int    `json:"port"`
}

// Conn is one established TCP connection seen on the host (a flow the business really uses).
type Conn struct {
	Local  string `json:"local"`  // ip:port
	Remote string `json:"remote"` // ip:port
}

// Firewall is the host firewall as the host itself prints it (read-only).
type Firewall struct {
	Readable bool     `json:"readable"`
	Kind     string   `json:"kind,omitempty"` // iptables | nftables
	Rules    string   `json:"rules,omitempty"`
	Tools    []string `json:"tools"` // firewall commands present on the host: nft, iptables
	Why      string   `json:"why,omitempty"`
}

// Roles a person can give a host with `collect host --role`.
const (
	RoleFoothold = "foothold" // where an attacker is assumed to start (e.g. the internet-facing web server)
	RoleAdmin    = "admin"    // where administrators connect from; its SSH to other hosts stays allowed
)

// parseHex4 reads a /proc little-endian IPv4 word ("0100007F" = 127.0.0.1).
func parseHex4(h string) (netip.Addr, bool) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 4 {
		return netip.Addr{}, false
	}
	var a [4]byte
	binary.BigEndian.PutUint32(a[:], binary.LittleEndian.Uint32(b))
	return netip.AddrFrom4(a), true
}

// parseHex16 reads a /proc/net/tcp6 address: four little-endian 32-bit words.
func parseHex16(h string) (netip.Addr, bool) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 16 {
		return netip.Addr{}, false
	}
	var a [16]byte
	for i := 0; i < 4; i++ {
		binary.BigEndian.PutUint32(a[i*4:], binary.LittleEndian.Uint32(b[i*4:i*4+4]))
	}
	return netip.AddrFrom16(a).Unmap(), true
}

type route struct {
	iface  string
	prefix netip.Prefix
	gw     netip.Addr
}

// ParseRoutes reads /proc/net/route: connected prefixes per interface and the default gateway.
func ParseRoutes(text string) (connected []route, gateway string) {
	for i, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 8 {
			continue
		}
		dst, ok1 := parseHex4(f[1])
		gw, ok2 := parseHex4(f[2])
		mask, ok3 := parseHex4(f[7])
		flags, err := strconv.ParseUint(f[3], 16, 32)
		if !ok1 || !ok2 || !ok3 || err != nil || flags&1 == 0 {
			continue
		}
		bits := 0
		for _, b := range mask.As4() {
			for b != 0 {
				bits += int(b & 1)
				b >>= 1
			}
		}
		if dst.IsUnspecified() && bits == 0 {
			if !gw.IsUnspecified() {
				gateway = gw.String()
			}
			continue
		}
		if gw.IsUnspecified() {
			connected = append(connected, route{iface: f[0], prefix: netip.PrefixFrom(dst, bits).Masked(), gw: gw})
		}
	}
	return connected, gateway
}

// ParseLocalAddrs reads the IPv4 addresses the kernel owns from /proc/net/fib_trie ("/32 host LOCAL").
func ParseLocalAddrs(text string) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	last := ""
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "|-- ") {
			last = strings.TrimPrefix(t, "|-- ")
			continue
		}
		if strings.HasPrefix(t, "/32 host LOCAL") && last != "" {
			a, err := netip.ParseAddr(last)
			if err == nil && a.Is4() && !a.IsLoopback() && !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

// Addresses joins local addresses with their connected route; an address with no route keeps /32.
func Addresses(local []netip.Addr, connected []route) []Addr {
	var out []Addr
	for _, a := range local {
		best := Addr{CIDR: netip.PrefixFrom(a, 32).String()}
		bits := -1
		for _, r := range connected {
			if r.prefix.Contains(a) && r.prefix.Bits() > bits {
				bits = r.prefix.Bits()
				best = Addr{Iface: r.iface, CIDR: netip.PrefixFrom(a, r.prefix.Bits()).String()}
			}
		}
		out = append(out, best)
		if len(out) == maxAddrs {
			break
		}
	}
	return out
}

// ParseTCP reads /proc/net/tcp or tcp6: listening sockets (state 0A) and established connections (01).
func ParseTCP(text string, v6 bool) (listens []Listen, conns []Conn) {
	addr := func(s string) (netip.AddrPort, bool) {
		ip, port, ok := strings.Cut(s, ":")
		if !ok {
			return netip.AddrPort{}, false
		}
		p, err := strconv.ParseUint(port, 16, 16)
		if err != nil {
			return netip.AddrPort{}, false
		}
		var a netip.Addr
		var good bool
		if v6 {
			a, good = parseHex16(ip)
		} else {
			a, good = parseHex4(ip)
		}
		return netip.AddrPortFrom(a, uint16(p)), good
	}
	for i, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 4 {
			continue
		}
		l, ok1 := addr(f[1])
		r, ok2 := addr(f[2])
		if !ok1 || !ok2 {
			continue
		}
		switch f[3] {
		case "0A":
			if len(listens) < maxListens {
				listens = append(listens, Listen{Addr: l.Addr().String(), Port: int(l.Port())})
			}
		case "01":
			if len(conns) < maxConns && l.Addr().Is4() && r.Addr().Is4() && !l.Addr().IsLoopback() {
				conns = append(conns, Conn{Local: l.String(), Remote: r.String()})
			}
		}
	}
	return listens, conns
}

func dedupeListens(l []Listen) []Listen {
	sort.Slice(l, func(i, j int) bool {
		if l[i].Port != l[j].Port {
			return l[i].Port < l[j].Port
		}
		return l[i].Addr < l[j].Addr
	})
	var out []Listen
	for i, x := range l {
		if i == 0 || x != l[i-1] {
			out = append(out, x)
		}
	}
	return out
}

// readFirewall prints the live firewall with the host's own tools; only on "/" and as root.
func readFirewall(root string) Firewall {
	fw := Firewall{Tools: []string{}}
	for _, t := range []string{"nft", "iptables"} {
		for _, d := range []string{"/usr/sbin/", "/sbin/", "/usr/bin/", "/bin/"} {
			if fi, err := os.Stat(filepath.Join(root, d, t)); err == nil && !fi.IsDir() {
				fw.Tools = append(fw.Tools, t)
				break
			}
		}
	}
	switch {
	case root != "/":
		fw.Why = "a mounted root is read from files; the live firewall is read only on the host itself"
		return fw
	case os.Geteuid() != 0:
		fw.Why = "collect as root to read the firewall"
		return fw
	}
	run := func(name string, args ...string) (string, bool) {
		path, err := exec.LookPath(name)
		if err != nil {
			return "", false
		}
		cmd := exec.Command(path, args...)
		done := make(chan struct{})
		var out []byte
		var rerr error
		go func() { out, rerr = cmd.Output(); close(done) }()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			return "", false
		}
		if rerr != nil || len(out) > maxFirewall {
			return "", false
		}
		return string(out), true
	}
	if out, ok := run("nft", "list", "ruleset"); ok && strings.TrimSpace(out) != "" {
		return Firewall{Readable: true, Kind: "nftables", Rules: out, Tools: fw.Tools}
	}
	if out, ok := run("iptables-save"); ok {
		return Firewall{Readable: true, Kind: "iptables", Rules: out, Tools: fw.Tools}
	}
	if len(fw.Tools) == 0 {
		return Firewall{Readable: true, Tools: fw.Tools} // no firewall tool at all: nothing filters
	}
	fw.Why = "the firewall tools did not answer"
	return fw
}

// collectNet adds addresses, listening sockets, live flows and the firewall to a snapshot.
func collectNet(root string, s *Snapshot) {
	at := func(p string) string { return filepath.Join(root, filepath.FromSlash(p)) }
	fib, _ := readSmallProc(at("/proc/net/fib_trie"))
	rt, _ := readSmallProc(at("/proc/net/route"))
	connected, gw := ParseRoutes(rt)
	s.Addrs = Addresses(ParseLocalAddrs(fib), connected)
	s.Gateway = gw
	var listens []Listen
	var conns []Conn
	for _, f := range []struct {
		p  string
		v6 bool
	}{{"/proc/net/tcp", false}, {"/proc/net/tcp6", true}} {
		text, err := readSmallProc(at(f.p))
		if err != nil {
			continue
		}
		l, c := ParseTCP(text, f.v6)
		listens = append(listens, l...)
		conns = append(conns, c...)
	}
	s.Listens = dedupeListens(listens)
	if len(conns) > maxConns {
		conns = conns[:maxConns]
	}
	s.Conns = conns
	fw := readFirewall(root)
	s.Firewall = &fw
}

// readSmallProc reads a /proc file (its size shows as 0, so it is read up to the bound).
func readSmallProc(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	buf := make([]byte, 0, 64<<10)
	tmp := make([]byte, 32<<10)
	for len(buf) <= 4<<20 {
		n, err := f.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil || n == 0 {
			break
		}
	}
	if len(buf) > 4<<20 {
		return "", fmt.Errorf("%s is larger than 4 MiB", p)
	}
	return string(buf), nil
}

// validateNet checks the network part of a snapshot (fail-closed, like the rest).
func validateNet(s *Snapshot) error {
	bad := func(what, v string) error {
		return fmt.Errorf("SOLUTION: re-collect the host with `securenetes collect host`; this snapshot is refused "+
			"(%s %q is not allowed)", what, v)
	}
	if len(s.Addrs) > maxAddrs || len(s.Listens) > maxListens || len(s.Conns) > maxConns {
		return bad("size", "too many network entries")
	}
	for _, a := range s.Addrs {
		p, err := netip.ParsePrefix(a.CIDR)
		if err != nil || !p.Addr().Is4() || (a.Iface != "" && !reIface.MatchString(a.Iface)) {
			return bad("address", a.Iface+" "+a.CIDR)
		}
	}
	if s.Gateway != "" {
		if g, err := netip.ParseAddr(s.Gateway); err != nil || !g.Is4() {
			return bad("gateway", s.Gateway)
		}
	}
	for _, l := range s.Listens {
		if _, err := netip.ParseAddr(l.Addr); err != nil || l.Port < 1 || l.Port > 65535 {
			return bad("listening socket", fmt.Sprintf("%s:%d", l.Addr, l.Port))
		}
	}
	for _, c := range s.Conns {
		for _, ap := range []string{c.Local, c.Remote} {
			if a, err := netip.ParseAddrPort(ap); err != nil || !a.Addr().Is4() || a.Port() == 0 {
				return bad("connection", ap)
			}
		}
	}
	switch s.Role {
	case "", RoleFoothold, RoleAdmin:
	default:
		return bad("role", s.Role)
	}
	if fw := s.Firewall; fw != nil {
		if len(fw.Rules) > maxFirewall || (fw.Kind != "" && fw.Kind != "iptables" && fw.Kind != "nftables") {
			return bad("firewall", fw.Kind)
		}
		for _, t := range fw.Tools {
			if t != "nft" && t != "iptables" {
				return bad("firewall tool", t)
			}
		}
	}
	return nil
}
