package graph

import (
	"sort"
	"strings"

	"github.com/mzpworkspace/securenetes/internal/rules"
)

const sink = "__sink__"
const inf = 1_000_000_000

type edgeFix struct {
	cost  int
	rules []string
	how   string
}

// EdgeFix: label -> business cost of cutting it, the rules that create it, and the fix.
var EdgeFix = map[string]edgeFix{
	"LoadBalancer":   {4, []string{"SN014"}, "stop exposing it directly: ClusterIP behind an authenticated Ingress"},
	"NodePort":       {4, []string{"SN014"}, "stop exposing it directly: ClusterIP behind an authenticated Ingress"},
	"Ingress":        {4, nil, "put authentication / WAF in front of this Ingress route"},
	"routes to":      {50, nil, "split the workload so the exposed part has no access onward"},
	"holds token of": {1, []string{"SN011"}, "automountServiceAccountToken: false"},
	"reads":          {4, []string{"SN010"}, "stop mounting this Secret in an internet-reachable pod; move the work behind it"},
	"can escape to":  {1, []string{"SN001", "SN004", "SN005", "SN009"}, "remove privileged / hostPath / host namespaces"},
	"is granted":     {2, []string{"SN012", "SN013", "SN020", "SN021"}, "narrow the role or delete the binding"},
	"can connect to": {2, []string{"SN041"}, "add a NetworkPolicy so only the app that needs the database can reach it"},
	"stores":         {50, []string{"SN040"}, "the database holds the data: require a password and close the paths into it"},
}

func capacity(label, src string) int {
	if src == Internet && label == "is granted" {
		return 1 // anonymous binding: deleting it is almost always safe
	}
	if f, ok := EdgeFix[label]; ok {
		return f.cost
	}
	return 4
}

type pair struct{ u, v string }

// MinCut computes the cheapest set of edges whose removal leaves no attack path (Edmonds-Karp).
func MinCut(g *Graph) (int, []pair, map[pair]string) {
	cap := map[pair]int{}
	adj := map[string]map[string]bool{}
	labels := map[pair]string{}
	link := func(a, b string) {
		if adj[a] == nil {
			adj[a] = map[string]bool{}
		}
		adj[a][b] = true
	}
	for _, e := range g.Edges {
		if IsTarget(g.Nodes[e.Src]) {
			continue
		}
		p := pair{e.Src, e.Dst}
		cap[p] += capacity(e.Label, e.Src)
		if _, ok := labels[p]; !ok {
			labels[p] = e.Label
		}
		link(e.Src, e.Dst)
		link(e.Dst, e.Src)
	}
	for _, n := range g.NodeOrder {
		if IsTarget(g.Nodes[n]) {
			cap[pair{n, sink}] = inf
			link(n, sink)
			link(sink, n)
		}
	}
	flow := map[pair]int{}
	residual := func(u, v string) int { return cap[pair{u, v}] - flow[pair{u, v}] }
	sortedNb := func(u string) []string {
		var l []string
		for v := range adj[u] {
			l = append(l, v)
		}
		sort.Strings(l)
		return l
	}
	total := 0
	for {
		parent := map[string]*string{Internet: nil}
		q := []string{Internet}
		for len(q) > 0 {
			if _, done := parent[sink]; done {
				break
			}
			u := q[0]
			q = q[1:]
			for _, v := range sortedNb(u) {
				if _, ok := parent[v]; !ok && residual(u, v) > 0 {
					uu := u
					parent[v] = &uu
					q = append(q, v)
				}
			}
		}
		if _, ok := parent[sink]; !ok {
			break
		}
		var path []pair
		for v := sink; parent[v] != nil; v = *parent[v] {
			path = append(path, pair{*parent[v], v})
		}
		push := inf
		for _, p := range path {
			if r := residual(p.u, p.v); r < push {
				push = r
			}
		}
		for _, p := range path {
			flow[p] += push
			flow[pair{p.v, p.u}] -= push
		}
		total += push
	}
	seen := map[string]bool{Internet: true}
	q := []string{Internet}
	for len(q) > 0 {
		u := q[0]
		q = q[1:]
		for v := range adj[u] {
			if !seen[v] && residual(u, v) > 0 {
				seen[v] = true
				q = append(q, v)
			}
		}
	}
	var cut []pair
	for p, c := range cap {
		if c != 0 && p.v != sink && seen[p.u] && !seen[p.v] {
			cut = append(cut, p)
		}
	}
	sort.Slice(cut, func(i, j int) bool {
		if cut[i].u != cut[j].u {
			return cut[i].u < cut[j].u
		}
		return cut[i].v < cut[j].v
	})
	return total, cut, labels
}

// Fix names one finding a choke point is closed by.
type Fix struct {
	Rule     string `json:"rule"`
	Resource string `json:"resource"`
	AutoFix  bool   `json:"auto_fix"`
	How      string `json:"how,omitempty"`
}

// ChokePoint is one edge of the minimum cut.
type ChokePoint struct {
	Edge        []string `json:"edge"`
	Link        string   `json:"link"`
	BreaksPaths int      `json:"breaks_paths"`
	Cost        int      `json:"cost"`
	How         string   `json:"how"`
	Fixes       []Fix    `json:"fixes"`
}

// Result of choke-point analysis.
type Result struct {
	Paths       int          `json:"paths"`
	ChokePoints []ChokePoint `json:"choke_points"`
	Actions     []Fix        `json:"actions"`
	TotalCost   int          `json:"total_cost"`
}

func isBindingKind(res string) bool {
	k := strings.SplitN(res, "/", 2)[0]
	return k == "RoleBinding" || k == "ClusterRoleBinding" || k == "Role" || k == "ClusterRole"
}

// ChokePoints: the fewest, cheapest fixes that cut every attack path at once.
func ChokePoints(g *Graph, findings []rules.Finding) Result {
	paths := AttackPaths(g, 500)
	cost, cut, labels := MinCut(g)
	byRes := map[string][]rules.Finding{}
	for _, f := range findings {
		byRes[f.Resource] = append(byRes[f.Resource], f)
	}
	var points []ChokePoint
	for _, e := range cut {
		lbl := labels[e]
		fix, ok := EdgeFix[lbl]
		if !ok {
			fix = edgeFix{4, nil, "remove this link"}
		}
		rs, how := fix.rules, fix.how
		if e.u == Internet && lbl == "is granted" {
			rs, how = []string{"SN021"}, "delete the binding to anonymous users"
		}
		want := map[string]bool{}
		for _, r := range rs {
			want[r] = true
		}
		set := map[[2]string]bool{}
		for _, res := range []string{e.u, e.v} {
			for _, f := range byRes[res] {
				if want[f.RuleID] {
					set[[2]string{f.RuleID, f.Resource}] = true
				}
			}
		}
		if lbl == "is granted" && len(set) == 0 {
			for _, f := range findings {
				if want[f.RuleID] && isBindingKind(f.Resource) {
					set[[2]string{f.RuleID, f.Resource}] = true
				}
			}
		}
		var keys [][2]string
		for k := range set {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i][0] != keys[j][0] {
				return keys[i][0] < keys[j][0]
			}
			return keys[i][1] < keys[j][1]
		})
		fixes := []Fix{}
		for _, k := range keys {
			fixes = append(fixes, Fix{Rule: k[0], Resource: k[1], AutoFix: rules.ByID[k[0]] != nil && rules.ByID[k[0]].Fix != nil})
		}
		breaks := 0
		for _, p := range paths {
			for i := 0; i+1 < len(p); i++ {
				if p[i] == e.u && p[i+1] == e.v {
					breaks++
					break
				}
			}
		}
		points = append(points, ChokePoint{[]string{e.u, e.v}, lbl, breaks, capacity(lbl, e.u), how, fixes})
	}
	sort.SliceStable(points, func(i, j int) bool {
		a, b := points[i], points[j]
		if a.BreaksPaths != b.BreaksPaths {
			return a.BreaksPaths > b.BreaksPaths
		}
		if a.Cost != b.Cost {
			return a.Cost < b.Cost
		}
		if a.Edge[0] != b.Edge[0] {
			return a.Edge[0] < b.Edge[0]
		}
		return a.Edge[1] < b.Edge[1]
	})
	actions := []Fix{}
	seen := map[[2]string]bool{}
	for _, p := range points {
		fx := p.Fixes
		if len(fx) == 0 {
			fx = []Fix{{Rule: "", Resource: p.Edge[0]}}
		}
		for _, f := range fx {
			k := [2]string{f.Rule, f.Resource}
			if !seen[k] {
				seen[k] = true
				f.How = p.How
				actions = append(actions, f)
			}
		}
	}
	if points == nil {
		points = []ChokePoint{}
	}
	if len(cut) == 0 {
		cost = 0
	}
	return Result{len(paths), points, actions, cost}
}

// RemainingPathsAfter returns the attack paths left once the given edges are removed.
func RemainingPathsAfter(g *Graph, cutEdges [][]string) [][]string {
	drop := map[pair]bool{}
	for _, e := range cutEdges {
		drop[pair{e[0], e[1]}] = true
	}
	h := New()
	for _, n := range g.NodeOrder {
		h.AddNode(n, g.Nodes[n])
	}
	for _, e := range g.Edges {
		if !drop[pair{e.Src, e.Dst}] {
			h.AddEdge(e.Src, e.Dst, e.Label)
		}
	}
	return AttackPaths(h, 10_000)
}
