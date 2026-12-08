package host

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/mzpworkspace/securenetes/internal/rules"
)

// Network rule IDs, with the ATT&CK technique each one opens.
const (
	MgmtCrossSegment = "NET001" // T1021: a remote-management port answers other segments (lateral movement)
	DBCrossSegment   = "NET002" // T1021: a database port answers other segments
	NoDefaultDeny    = "NET003" // T1599: the host accepts every inbound connection nothing else blocks
)

func init() {
	Technique[MgmtCrossSegment] = "T1021"
	Technique[DBCrossSegment] = "T1021"
	Technique[NoDefaultDeny] = "T1599"
}

// MgmtPorts: remote administration. DBPorts: data stores.
var (
	MgmtPorts = map[int]string{22: "SSH", 23: "Telnet", 2375: "Docker API", 2376: "Docker API (TLS)",
		3389: "RDP", 5985: "WinRM", 5986: "WinRM (TLS)", 5900: "VNC"}
	DBPorts = map[int]string{1433: "SQL Server", 1521: "Oracle", 3306: "MySQL", 5432: "PostgreSQL", 5984: "CouchDB",
		6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB"}
)

// Network is a company network rebuilt from its host snapshots: segments are the hosts' subnets.
type Network struct {
	Hosts    []*Snapshot
	Files    []string
	Segments []netip.Prefix
}

// Exposed is one listening socket reachable on one of the host's addresses.
type Exposed struct {
	Host *Snapshot
	IP   netip.Addr
	Seg  netip.Prefix
	Port int
}

// BuildNetwork groups hosts by subnet. Only hosts with network data take part.
func BuildNetwork(snaps []*Snapshot, files []string) *Network {
	n := &Network{}
	seen := map[netip.Prefix]bool{}
	for i, s := range snaps {
		if len(s.Addrs) == 0 {
			continue
		}
		n.Hosts = append(n.Hosts, s)
		if i < len(files) {
			n.Files = append(n.Files, files[i])
		} else {
			n.Files = append(n.Files, "")
		}
		for _, a := range s.Addrs {
			if p, err := netip.ParsePrefix(a.CIDR); err == nil && p.Bits() < 32 && !seen[p.Masked()] {
				seen[p.Masked()] = true
				n.Segments = append(n.Segments, p.Masked())
			}
		}
	}
	sort.Slice(n.Segments, func(i, j int) bool { return n.Segments[i].Addr().Less(n.Segments[j].Addr()) })
	return n
}

// IPs of a host with their segment.
func IPs(s *Snapshot) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range s.Addrs {
		if p, err := netip.ParsePrefix(a.CIDR); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// ExposedPorts lists every (address, port) where the host answers off the loopback.
func (n *Network) ExposedPorts(s *Snapshot) []Exposed {
	var out []Exposed
	seen := map[string]bool{}
	for _, l := range s.Listens {
		b, err := netip.ParseAddr(l.Addr)
		if err != nil || b.IsLoopback() {
			continue
		}
		for _, p := range IPs(s) {
			if !b.IsUnspecified() && b != p.Addr() {
				continue
			}
			k := p.Addr().String() + ":" + strconv.Itoa(l.Port)
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, Exposed{Host: s, IP: p.Addr(), Seg: p.Masked(), Port: l.Port})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].IP.Less(out[j].IP)
	})
	return out
}

// Peers are the addresses that really use ip:port today (established connections seen on either side).
func (n *Network) Peers(ip netip.Addr, port int) []netip.Addr {
	want := netip.AddrPortFrom(ip, uint16(port))
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	add := func(a netip.Addr) {
		if a != ip && !a.IsLoopback() && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	for _, s := range n.Hosts {
		for _, c := range s.Conns {
			l, e1 := netip.ParseAddrPort(c.Local)
			r, e2 := netip.ParseAddrPort(c.Remote)
			if e1 != nil || e2 != nil {
				continue
			}
			if r == want {
				add(l.Addr())
			}
			if l == want {
				add(r.Addr())
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

// Admins are the addresses of hosts marked --role admin.
func (n *Network) Admins() []netip.Addr {
	var out []netip.Addr
	for _, s := range n.Hosts {
		if s.Role == RoleAdmin {
			for _, p := range IPs(s) {
				out = append(out, p.Addr())
			}
		}
	}
	return out
}

// DefaultDeny reports whether the host firewall drops inbound connections by default.
func DefaultDeny(s *Snapshot) bool {
	fw := s.Firewall
	if fw == nil || !fw.Readable {
		return false
	}
	switch fw.Kind {
	case "iptables":
		return strings.Contains(fw.Rules, ":INPUT DROP") || strings.Contains(fw.Rules, ":INPUT REJECT")
	case "nftables":
		for _, chain := range strings.Split(fw.Rules, "chain ") {
			if strings.Contains(chain, "hook input") && strings.Contains(chain, "policy drop") {
				return true
			}
		}
	}
	return false
}

func fwNote(s *Snapshot) string {
	if s.Firewall == nil || !s.Firewall.Readable {
		why := "not collected"
		if s.Firewall != nil && s.Firewall.Why != "" {
			why = s.Firewall.Why
		}
		return "; host firewall not read (" + why + ")"
	}
	if s.Firewall.Kind == "" {
		return "; no host firewall"
	}
	return "; the " + s.Firewall.Kind + " rules do not drop it by default"
}

// otherSegments counts segments the address does not belong to.
func (n *Network) otherSegments(seg netip.Prefix) int {
	c := 0
	for _, s := range n.Segments {
		if s != seg {
			c++
		}
	}
	return c
}

// ScanNetwork finds the holes between segments. With one segment there is nothing between segments to judge.
func ScanNetwork(n *Network) []rules.Finding {
	var out []rules.Finding
	if len(n.Segments) < 2 {
		return out
	}
	for i, s := range n.Hosts {
		if DefaultDeny(s) {
			continue
		}
		res := "Host/" + s.Hostname
		add := func(id, title, sev, detail, sol string, fixable bool) {
			out = append(out, rules.Finding{RuleID: id, Title: title + " (" + Technique[id] + ")", Severity: sev,
				Resource: res, Detail: detail, Fixable: fixable, Solution: sol, Source: n.Files[i]})
		}
		var other []string
		for _, e := range n.ExposedPorts(s) {
			others := n.otherSegments(e.Seg)
			where := fmt.Sprintf("%s:%d answers %d other segment(s)%s", e.IP, e.Port, others, fwNote(s))
			switch {
			case MgmtPorts[e.Port] != "":
				add(MgmtCrossSegment, MgmtPorts[e.Port]+" reachable from other segments", "high", where,
					"Allow it only from its own segment, the hosts that use it and the admin hosts; drop the rest (heal script).", true)
			case DBPorts[e.Port] != "":
				add(DBCrossSegment, DBPorts[e.Port]+" reachable from other segments", "critical", where,
					"Allow it only from its own segment and the hosts that use it; drop the rest (heal script).", true)
			default:
				other = append(other, fmt.Sprintf("%s:%d", e.IP, e.Port))
			}
		}
		if len(other) > 0 {
			add(NoDefaultDeny, "Inbound is open by default", "medium",
				"no default-deny inbound policy; also open: "+strings.Join(other, ", ")+fwNote(s),
				"Add a default-deny inbound policy that lists the services you mean to expose (a person decides: a "+
					"public web port must stay open).", false)
		}
	}
	return out
}

// Allow is the firewall heal for one port: who may still connect, everyone else is dropped.
type Allow struct {
	Port    int
	Reason  string
	Sources []string // prefixes and addresses
}

// FirewallPlan builds the allow-lists for one host from its NET001/NET002 holes.
func (n *Network) FirewallPlan(s *Snapshot) []Allow {
	if len(n.Segments) < 2 || DefaultDeny(s) {
		return nil
	}
	byPort := map[int]map[string]bool{}
	reason := map[int]string{}
	admins := n.Admins()
	for _, e := range n.ExposedPorts(s) {
		mg, db := MgmtPorts[e.Port] != "", DBPorts[e.Port] != ""
		if !mg && !db {
			continue
		}
		set := byPort[e.Port]
		if set == nil {
			set = map[string]bool{}
			byPort[e.Port] = set
		}
		set[e.Seg.String()] = true
		for _, p := range n.Peers(e.IP, e.Port) {
			set[p.String()] = true
		}
		if mg {
			for _, a := range admins {
				set[a.String()] = true
			}
			reason[e.Port] = MgmtPorts[e.Port]
		} else {
			reason[e.Port] = DBPorts[e.Port]
		}
	}
	var out []Allow
	for port, set := range byPort {
		var src []string
		for k := range set {
			src = append(src, k)
		}
		sort.Strings(src)
		out = append(out, Allow{Port: port, Reason: reason[port], Sources: src})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// FirewallScript is the network heal for one host: nftables when the host has nft, iptables otherwise.
// A dry run by default; `--apply` (as root) adds the rules, checks they loaded and removes them on failure.
// Only the listed ports are touched; everything else keeps the host's own policy.
func FirewallScript(n *Network, s *Snapshot) string {
	plan := n.FirewallPlan(s)
	var b strings.Builder
	fmt.Fprintf(&b, `#!/bin/sh
# Securenetes network heal for host %s, made from the snapshot taken %s.
# Every rule was attacked again on the mirror of this network before this script was written.
# Dry run:  sh heal-net.sh              Apply: sudo sh heal-net.sh --apply   (needs your approval)
set -eu
APPLY=0
[ "${1:-}" = "--apply" ] && APPLY=1
if [ "$APPLY" = 1 ] && [ "$(id -u)" != 0 ]; then echo "SOLUTION: run as root: sudo sh $0 --apply" >&2; exit 2; fi
`, s.Hostname, s.Taken)
	if len(plan) == 0 {
		b.WriteString("echo '== nothing to heal between segments on this host'\n")
		return b.String()
	}
	var nft, ipt strings.Builder
	nft.WriteString("table inet securenetes {\n  chain input {\n    type filter hook input priority -10; policy accept;\n" +
		"    iif \"lo\" accept\n    ct state established,related accept\n")
	ipt.WriteString("iptables -N SECURENETES 2>/dev/null || iptables -F SECURENETES\n" +
		"iptables -C INPUT -j SECURENETES 2>/dev/null || iptables -I INPUT 1 -j SECURENETES\n" +
		"iptables -A SECURENETES -i lo -j RETURN\n" +
		"iptables -A SECURENETES -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN\n")
	for _, a := range plan {
		fmt.Fprintf(&b, "echo '== %d (%s): allow %s; drop everyone else'\n", a.Port, a.Reason, strings.Join(a.Sources, ", "))
		fmt.Fprintf(&nft, "    tcp dport %d ip saddr { %s } accept\n    tcp dport %d drop\n", a.Port, strings.Join(a.Sources, ", "), a.Port)
		for _, src := range a.Sources {
			fmt.Fprintf(&ipt, "iptables -A SECURENETES -p tcp --dport %d -s %s -j RETURN\n", a.Port, src)
		}
		fmt.Fprintf(&ipt, "iptables -A SECURENETES -p tcp --dport %d -j DROP\n", a.Port)
	}
	nft.WriteString("  }\n}\n")
	fmt.Fprintf(&b, `NFT_RULES='%s'
apply_nft() {
  nft delete table inet securenetes 2>/dev/null || true
  if ! printf '%%s' "$NFT_RULES" | nft -f /dev/stdin; then nft delete table inet securenetes 2>/dev/null || true; echo "SOLUTION: nft refused the rules; nothing changed" >&2; exit 3; fi
  nft list table inet securenetes >/dev/null
}
apply_iptables() {
  if ! { %s; }; then iptables -D INPUT -j SECURENETES 2>/dev/null || true; iptables -F SECURENETES 2>/dev/null || true; iptables -X SECURENETES 2>/dev/null || true; echo "SOLUTION: iptables refused the rules; nothing changed" >&2; exit 3; fi
}
if command -v nft >/dev/null 2>&1; then
  if [ "$APPLY" = 1 ]; then apply_nft; else printf 'would load (nftables):\n%%s' "$NFT_RULES"; fi
elif command -v iptables >/dev/null 2>&1; then
  if [ "$APPLY" = 1 ]; then apply_iptables; else printf 'would run (iptables):\n%%s' %s; fi
else
  echo "SOLUTION: install nftables (or iptables), then run this again" >&2; exit 2
fi
if [ "$APPLY" = 1 ]; then echo "== healed; make it survive a reboot with your distribution's firewall service (nftables.service / iptables-save)"; else echo "== dry run: nothing changed (add --apply)"; fi
`, nft.String(), strings.ReplaceAll(strings.TrimSpace(ipt.String()), "\n", " && "), q(ipt.String()))
	return b.String()
}
