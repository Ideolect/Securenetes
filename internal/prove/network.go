package prove

import (
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/internal/host"
)

// NetMirror is a running copy of a company network: one internal Docker network per segment with the same
// subnet, every host at its own address, a router where the hosts' gateway is, and an attacker per segment.
type NetMirror struct {
	Differences []string
	nets        []string
	net         string
	routerIP    map[netip.Prefix]netip.Addr
	attacker    map[netip.Prefix]string
	attackerIP  map[netip.Prefix]netip.Addr
	router      string
	box         map[string]string // hostname -> container
	pws         map[string]string // canary password per account name (shared: password reuse)
	images      []string
	containers  []string
}

// free picks addresses no host uses, from the top of the segment down.
func free(seg netip.Prefix, used map[netip.Addr]bool, n int) ([]netip.Addr, error) {
	var out []netip.Addr
	if seg.Bits() > 29 {
		return nil, fmt.Errorf("segment %s is too small to add a router and an attacker", seg)
	}
	last := seg.Masked().Addr().As4()
	size := uint32(1) << (32 - seg.Bits())
	base := uint32(last[0])<<24 | uint32(last[1])<<16 | uint32(last[2])<<8 | uint32(last[3])
	for i := size - 2; i >= 1 && len(out) < n; i-- {
		v := base + i
		a := netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
		if !used[a] {
			used[a] = true
			out = append(out, a)
		}
	}
	if len(out) < n {
		return nil, fmt.Errorf("segment %s has no free addresses left for the mirror", seg)
	}
	return out, nil
}

func sshPort(s *host.Snapshot) int {
	if p, err := strconv.Atoi(s.SSHDOptions["port"]); err == nil && p > 0 {
		return p
	}
	return 22
}

// listenScript stands up the host's other listening sockets so reachability in the mirror is real.
func listenScript(s *host.Snapshot) (string, []string) {
	var b strings.Builder
	var diffs []string
	ssh := sshPort(s)
	seen := map[string]bool{}
	for _, l := range s.Listens {
		a, err := netip.ParseAddr(l.Addr)
		if err != nil || l.Port == ssh {
			continue
		}
		bind := ""
		switch {
		case a.IsUnspecified():
		case a.Is4():
			bind = ",bind=" + a.String()
		default:
			diffs = append(diffs, fmt.Sprintf("%s:%d listens on an IPv6 address only: not stood up", l.Addr, l.Port))
			continue
		}
		k := fmt.Sprintf("%d%s", l.Port, bind)
		if seen[k] {
			continue
		}
		seen[k] = true
		fmt.Fprintf(&b, "socat TCP-LISTEN:%d%s,fork,reuseaddr SYSTEM:'echo sn-mirror' &\n", l.Port, bind)
	}
	b.WriteString("wait\n")
	return b.String(), diffs
}

// firewallFiles replicate the host's own firewall in its copy.
func firewallFiles(s *host.Snapshot) (files map[string]string, tools []string, restore string, diffs []string) {
	files = map[string]string{}
	fw := s.Firewall
	if fw == nil {
		return files, []string{"nftables"}, "", []string{"the snapshot has no firewall data (collected before the network mirror): nftables is installed in the copy"}
	}
	for _, t := range fw.Tools {
		if t == "nft" {
			tools = append(tools, "nftables")
		} else {
			tools = append(tools, t)
		}
	}
	switch {
	case !fw.Readable:
		diffs = append(diffs, "the host firewall was not read ("+fw.Why+"): the copy has no host firewall")
	case fw.Kind == "iptables":
		files["fw.rules"] = fw.Rules
		restore = "iptables-restore < /sn/fw.rules"
	case fw.Kind == "nftables":
		files["fw.nft"] = fw.Rules
		restore = "nft -f /sn/fw.nft"
	}
	return files, tools, restore, diffs
}

func (nm *NetMirror) run(m *Mirror, args ...string) (int, string) { return m.run(0, args...) }

// supernet is the smallest prefix holding every segment (the mirror's one Docker network).
func supernet(segs []netip.Prefix) (netip.Prefix, error) {
	if len(segs) == 0 {
		return netip.Prefix{}, fmt.Errorf("no segments")
	}
	for bits := segs[0].Bits(); bits >= 8; bits-- {
		p := netip.PrefixFrom(segs[0].Addr(), bits).Masked()
		all := true
		for _, s := range segs {
			all = all && p.Contains(s.Addr()) && p.Bits() <= s.Bits()
		}
		if all {
			return p, nil
		}
	}
	return netip.Prefix{}, fmt.Errorf("SOLUTION: the segments are too far apart to mirror on one machine (no /8 or " +
		"smaller holds them all); mirror each group of nearby segments on its own")
}

// StartNetwork builds the copy of the network. Docker filters traffic that leaves an internal network's subnet,
// so the copy uses one internal network that holds every segment; inside each container the address keeps its
// own segment's prefix and other segments are reached only through the router, as on the real network.
func (m *Mirror) StartNetwork(n *host.Network) (*NetMirror, error) {
	nm := &NetMirror{routerIP: map[netip.Prefix]netip.Addr{}, attacker: map[netip.Prefix]string{},
		attackerIP: map[netip.Prefix]netip.Addr{}, box: map[string]string{}}
	for _, s := range n.Hosts {
		if err := host.Validate(s); err != nil {
			return nil, err
		}
	}
	if err := m.ensureAttacker(); err != nil {
		return nil, err
	}
	super, err := supernet(n.Segments)
	if err != nil {
		return nil, err
	}
	used := map[netip.Addr]bool{}
	for _, s := range n.Hosts {
		for _, p := range host.IPs(s) {
			used[p.Addr()] = true
		}
	}
	for _, seg := range n.Segments {
		var gw netip.Addr
		for _, s := range n.Hosts {
			if g, err := netip.ParseAddr(s.Gateway); err == nil && seg.Contains(g) && !used[g] {
				gw = g
			}
		}
		count := 1
		if !gw.IsValid() {
			count = 2
		}
		addrs, err := free(seg, used, count)
		if err != nil {
			return nil, err
		}
		if gw.IsValid() {
			used[gw] = true
		} else {
			gw = addrs[1]
			nm.Differences = append(nm.Differences, fmt.Sprintf("segment %s: no gateway in the snapshots, the mirror router is %s", seg, gw))
		}
		nm.routerIP[seg], nm.attackerIP[seg] = gw, addrs[0]
	}
	bridge, err := free(super, used, 1)
	if err != nil {
		return nil, err
	}
	nm.net = m.Net + "-net"
	if c, out := nm.run(m, "network", "create", "--internal", "--subnet", super.String(), "--gateway", bridge[0].String(),
		"--label", label, nm.net); c != 0 {
		return nil, fmt.Errorf("SOLUTION: %s overlaps a network on this Docker host; run the mirror on another machine: %s",
			super, tailOf(out, 300))
	}
	nm.nets = append(nm.nets, nm.net)
	// place: start a container at its first address, then give it its segment prefixes and routes
	place := func(name, image string, extra []string, ips []netip.Prefix, cmd ...string) error {
		args := append([]string{"run", "-d", "--name", name, "--label", label, "--network", nm.net, "--ip",
			ips[0].Addr().String(), "--cap-add", "NET_ADMIN"}, extra...)
		if c, out := nm.run(m, append(append(args, image), cmd...)...); c != 0 {
			return fmt.Errorf("%s: %s", name, tailOf(out, 300))
		}
		nm.containers = append(nm.containers, name)
		sh := fmt.Sprintf("ip addr del %s/%d dev eth0", ips[0].Addr(), super.Bits())
		for _, p := range ips {
			sh += fmt.Sprintf(" && ip addr add %s dev eth0", p)
		}
		var on []netip.Prefix
		for _, p := range ips {
			on = append(on, p.Masked())
		}
		for _, seg := range n.Segments {
			if !containsPrefix(on, seg) && nm.routerIP[on[0]].IsValid() {
				sh += fmt.Sprintf(" && ip route replace %s via %s", seg, nm.routerIP[on[0]])
			}
		}
		if c, out := nm.run(m, "exec", name, "sh", "-c", sh); c != 0 {
			return fmt.Errorf("addresses of %s: %s", name, tailOf(out, 300))
		}
		return nil
	}
	// router: forwards between segments like the company's own router (its filtering is not read)
	nm.router = m.Net + "-router"
	var rips []netip.Prefix
	for _, seg := range n.Segments {
		rips = append(rips, netip.PrefixFrom(nm.routerIP[seg], seg.Bits()))
	}
	if err := place(nm.router, AttackerImage, []string{"--sysctl", "net.ipv4.ip_forward=1", "--sysctl",
		"net.ipv4.conf.all.send_redirects=0"}, rips, "sleep", "7200"); err != nil {
		nm.Close(m)
		return nil, err
	}
	nm.Differences = append(nm.Differences, "routers and network firewalls between segments are not read: the mirror "+
		"routes every segment openly, so a hole here is open unless a network device you have blocks it")
	// hosts
	pw := map[string]string{}
	nm.pws = pw
	for i, s := range n.Hosts {
		files, tools, restore, diffs := firewallFiles(s)
		listen, ldiffs := listenScript(s)
		files["listen.sh"] = listen
		for _, d := range append(diffs, ldiffs...) {
			nm.Differences = append(nm.Differences, s.Hostname+": "+d)
		}
		pkgs := append([]string{"socat", "iproute"}, tools...)
		tag := fmt.Sprintf("securenetes/mirror-host:%s-%d", m.Net, i)
		h, _, err := m.buildHost(s, tag, pw, buildExtra{pkgs: pkgs, files: files})
		if err != nil {
			nm.Close(m)
			return nil, err
		}
		nm.images = append(nm.images, tag)
		for _, d := range h.Differences {
			nm.Differences = append(nm.Differences, s.Hostname+": "+d)
		}
		name := fmt.Sprintf("%s-%s", m.Net, s.Hostname)
		if err := place(name, tag, []string{"--hostname", s.Hostname}, host.IPs(s)); err != nil {
			nm.Close(m)
			return nil, err
		}
		nm.box[s.Hostname] = name
		if restore != "" {
			if c, out := nm.run(m, "exec", name, "sh", "-c", restore); c != 0 {
				nm.Differences = append(nm.Differences, s.Hostname+": its firewall did not load in the copy: "+cut(out, 120))
			}
		}
		if c, out := nm.run(m, "exec", "-d", name, "sh", "/sn/listen.sh"); c != 0 {
			nm.Close(m)
			return nil, fmt.Errorf("listeners of %s: %s", s.Hostname, out)
		}
	}
	// one attacker per segment, so every hole is tried from a segment other than its own
	for _, seg := range n.Segments {
		name := fmt.Sprintf("%s-attacker-%s", m.Net, strings.NewReplacer(".", "-", "/", "-").Replace(seg.String()))
		if err := place(name, AttackerImage, nil, []netip.Prefix{netip.PrefixFrom(nm.attackerIP[seg], seg.Bits())},
			"sleep", "7200"); err != nil {
			nm.Close(m)
			return nil, err
		}
		nm.attacker[seg] = name
	}
	// sshd up
	for _, s := range n.Hosts {
		ip := host.IPs(s)[0].Addr().String()
		port := strconv.Itoa(sshPort(s))
		if !wait(func() bool {
			_, out := nm.run(m, "exec", nm.router, "sh", "-c", "nc -z -w 2 "+ip+" "+port+" >/dev/null 2>&1 && echo OPEN")
			return lastLine(out) == "OPEN"
		}, 40) {
			nm.Close(m)
			return nil, fmt.Errorf("the mirror of %s did not start sshd", s.Hostname)
		}
	}
	time.Sleep(time.Second)
	return nm, nil
}

func containsPrefix(l []netip.Prefix, p netip.Prefix) bool {
	for _, x := range l {
		if x == p {
			return true
		}
	}
	return false
}

// Close removes every container, network and image of the network mirror.
func (nm *NetMirror) Close(m *Mirror) {
	if nm == nil {
		return
	}
	for _, c := range nm.containers {
		m.run(0, "rm", "-f", c)
	}
	for _, n := range nm.nets {
		m.run(0, "network", "rm", n)
	}
	for _, i := range nm.images {
		m.run(0, "rmi", "-f", i)
	}
	nm.containers, nm.nets, nm.images = nil, nil, nil
}

type netAttack struct {
	target     string
	rule, hole string
	try        func() (bool, string)
	health     func() (bool, string)
}

// reused finds an account with a password on both hosts (password reuse: the attacker brings it along).
func reused(from, to *host.Snapshot) string {
	if from == nil {
		return ""
	}
	have := map[string]bool{}
	for _, u := range from.Users {
		if u.Password == host.PwSet && host.LoginShell(u.Shell) && u.UID != 0 {
			have[u.Name] = true
		}
	}
	for _, u := range to.Users {
		if have[u.Name] && u.Password == host.PwSet && host.LoginShell(u.Shell) {
			return u.Name
		}
	}
	return ""
}

// ProveNetwork attacks across segments in the copy, runs each host's real network heal script inside its
// copy, attacks again and checks that the flows the business uses still connect.
func ProveNetwork(m *Mirror, n *host.Network) ([]*Proof, *NetMirror, error) {
	if len(n.Segments) < 2 {
		return nil, nil, nil
	}
	nm, err := m.StartNetwork(n)
	if err != nil {
		return nil, nm, err
	}
	var foothold *host.Snapshot
	for _, s := range n.Hosts {
		if s.Role == host.RoleFoothold {
			foothold = s
			break
		}
	}
	footSeg := netip.Prefix{}
	if foothold != nil {
		footSeg = host.IPs(foothold)[0].Masked()
	}
	connect := func(container string, ip netip.Addr, port int) (bool, string) {
		_, out := nm.run(m, "exec", container, "sh", "-c", fmt.Sprintf("nc -z -w 3 %s %d >/dev/null 2>&1 && echo OPEN || echo CLOSED", ip, port))
		return lastLine(out) == "OPEN", fmt.Sprintf("%s:%d %s", ip, port, lastLine(out))
	}
	probe := func(from string, ip netip.Addr, port int) (bool, string) {
		_, out := nm.run(m, "exec", from, "sh", "-c", fmt.Sprintf("socat -u /dev/null TCP:%s:%d,connect-timeout=3 >/dev/null 2>&1 && echo OPEN || echo CLOSED", ip, port))
		return lastLine(out) == "OPEN", fmt.Sprintf("%s:%d %s", ip, port, lastLine(out))
	}
	byIP := map[netip.Addr]*host.Snapshot{}
	for _, s := range n.Hosts {
		for _, p := range host.IPs(s) {
			byIP[p.Addr()] = s
		}
	}
	var attacks []netAttack
	for _, f := range host.ScanNetwork(n) {
		if !f.Fixable {
			continue
		}
		var target *host.Snapshot
		for _, s := range n.Hosts {
			if "Host/"+s.Hostname == f.Resource {
				target = s
			}
		}
		ipPort := strings.Fields(f.Detail)[0]
		ap, err := netip.ParseAddrPort(ipPort)
		if err != nil || target == nil {
			continue
		}
		ip, port := ap.Addr(), int(ap.Port())
		var seg netip.Prefix
		for _, p := range host.IPs(target) {
			if p.Addr() == ip {
				seg = p.Masked()
			}
		}
		from := footSeg
		if !from.IsValid() || from == seg {
			for _, s := range n.Segments {
				if s != seg {
					from = s
					break
				}
			}
		}
		atk, atkIP := nm.attacker[from], nm.attackerIP[from]
		rule, tgt := f.RuleID, target
		user := ""
		if port == sshPort(target) {
			user = reused(foothold, target)
		}
		try := func() (bool, string) {
			ok, ev := connect(atk, ip, port)
			ev = fmt.Sprintf("from %s (segment %s): %s", atkIP, from, ev)
			if user != "" && ok {
				args := []string{"exec", atk, "sshpass", "-p", nm.pws[user], "ssh"}
				args = append(args, sshOpts...)
				args = append(args, "-o", "PubkeyAuthentication=no", "-p", strconv.Itoa(port), user+"@"+ip.String(), "id -u")
				_, out := m.run(30*time.Second, args...)
				ev += fmt.Sprintf("; lateral SSH as reused account %s: %s", user, cut(out, 60))
			}
			return ok, ev
		}
		health := func() (bool, string) {
			all, ev := true, []string{}
			ok, e := connect(nm.router, ip, port)
			all = all && ok
			ev = append(ev, "same segment: "+e)
			for _, p := range n.Peers(ip, port) {
				if peer := byIP[p]; peer != nil && peer != tgt {
					ok, e := probe(nm.box[peer.Hostname], ip, port)
					all = all && ok
					ev = append(ev, "used by "+peer.Hostname+": "+e)
				}
			}
			if host.MgmtPorts[port] != "" {
				for _, a := range n.Admins() {
					if peer := byIP[a]; peer != nil && peer != tgt {
						ok, e := probe(nm.box[peer.Hostname], ip, port)
						all = all && ok
						ev = append(ev, "admin "+peer.Hostname+": "+e)
					}
				}
			}
			return all, strings.Join(ev, "; ")
		}
		attacks = append(attacks, netAttack{"Host/" + tgt.Hostname, rule, fmt.Sprintf("%s %s:%d from segment %s", strings.TrimSuffix(f.Title,
			" ("+host.Technique[rule]+")"), ip, port, from), try, health})
	}
	before := make([]bool, len(attacks))
	evBefore := make([]string, len(attacks))
	for i, a := range attacks {
		before[i], evBefore[i] = a.try()
	}
	// heal: each host's real network heal script, inside its copy
	healErr := map[string]string{}
	for _, s := range n.Hosts {
		script := host.FirewallScript(n, s)
		tmp, err := os.CreateTemp("", "sn-heal-net-*.sh")
		if err != nil {
			return nil, nm, err
		}
		_, werr := tmp.WriteString(script)
		tmp.Close()
		if werr != nil {
			os.Remove(tmp.Name())
			return nil, nm, werr
		}
		c, out := nm.run(m, "cp", tmp.Name(), nm.box[s.Hostname]+":/sn/heal-net.sh")
		os.Remove(tmp.Name())
		if c != 0 {
			return nil, nm, fmt.Errorf("copy network heal into %s: %s", s.Hostname, out)
		}
		if c, out := m.run(2*time.Minute, "exec", nm.box[s.Hostname], "sh", "/sn/heal-net.sh", "--apply"); c != 0 {
			healErr[s.Hostname] = tailOf(out, 200)
		}
	}
	var proofs []*Proof
	for i, a := range attacks {
		after, evAfter := a.try()
		ok, evHealth := a.health()
		hp := "FAIL"
		if ok {
			hp = "PASS"
		}
		ev := []string{"before: " + evBefore[i], "after: " + evAfter, "health: " + evHealth}
		for name, e := range healErr {
			ev = append(ev, "the network heal failed on "+name+": "+e)
			hp = "FAIL"
		}
		for _, d := range nm.Differences {
			ev = append(ev, "difference: "+d)
		}
		proofs = append(proofs, (&Proof{Target: a.target, Hole: a.rule + " " + a.hole, Heal: "heal-net.sh (" + a.rule + ")",
			AttackBefore: verdict(before[i]), AttackAfter: verdict(after), HealthAfter: hp, Evidence: ev}).seal())
	}
	sort.SliceStable(proofs, func(i, j int) bool { return proofs[i].Hole < proofs[j].Hole })
	return proofs, nm, nil
}
