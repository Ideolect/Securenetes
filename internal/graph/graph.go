// Package graph builds the infra graph and finds attack paths and choke points.
//
// Nodes are resource refs plus special targets: internet (where an outside attacker starts),
// node:escape, cluster-admin, secrets:all-in-namespace/<ns>, Data/<ns>/<db>. An attack path is any route
// from internet to a Secret, a target or data.
package graph

import (
	"fmt"
	"reflect"

	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

// Special nodes.
const (
	Internet     = "internet"
	NodeEscape   = "node:escape"
	ClusterAdmin = "cluster-admin"
	SecretsAll   = "secrets:all-in-namespace"
)

// Edge is src -> dst with a label.
type Edge struct{ Src, Dst, Label string }

// Graph keeps node and edge insertion order (deterministic output).
type Graph struct {
	Nodes     map[string]string // id -> kind
	NodeOrder []string
	Edges     []Edge
	edgeSet   map[Edge]bool
	out       map[string][]Edge
}

// New returns an empty graph.
func New() *Graph {
	return &Graph{Nodes: map[string]string{}, edgeSet: map[Edge]bool{}, out: map[string][]Edge{}}
}

// AddNode adds a node once.
func (g *Graph) AddNode(id, kind string) {
	if _, ok := g.Nodes[id]; !ok {
		g.Nodes[id] = kind
		g.NodeOrder = append(g.NodeOrder, id)
	}
}

// AddEdge adds an edge once.
func (g *Graph) AddEdge(src, dst, label string) {
	e := Edge{src, dst, label}
	if !g.edgeSet[e] {
		g.edgeSet[e] = true
		g.Edges = append(g.Edges, e)
		g.out[src] = append(g.out[src], e)
	}
}

// Out edges of a node, in insertion order.
func (g *Graph) Out(id string) []Edge { return g.out[id] }

func selectorMatches(sel, labels map[string]any) bool {
	if len(sel) == 0 {
		return false
	}
	for _, k := range k8s.Keys(sel) {
		lv, ok := labels[k]
		if !ok && sel[k] == nil {
			continue
		}
		if !ok || !reflect.DeepEqual(lv, sel[k]) {
			return false
		}
	}
	return true
}

func strSet(v any) map[string]bool {
	out := map[string]bool{}
	for _, x := range k8s.List(v) {
		if s, ok := x.(string); ok {
			out[s] = true
		}
	}
	return out
}

func any_(m map[string]bool, keys ...string) bool {
	for _, k := range keys {
		if m[k] {
			return true
		}
	}
	return false
}

func rolePowers(role k8s.Doc) []string {
	var powers []string
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			powers = append(powers, p)
		}
	}
	for _, r := range k8s.List(role["rules"]) {
		rm := k8s.Map(r)
		verbs, res := strSet(rm["verbs"]), strSet(rm["resources"])
		if (verbs["*"] && res["*"]) || any_(verbs, "escalate", "bind", "impersonate") {
			add(ClusterAdmin)
			continue
		}
		if (res["secrets"] || res["*"]) && any_(verbs, "get", "list", "watch", "*") {
			add(SecretsAll)
		}
		if (res["pods"] && any_(verbs, "create", "*")) || any_(res, "pods/exec", "pods/attach", "nodes/proxy") {
			add(NodeEscape)
		}
		if res["serviceaccounts/token"] && any_(verbs, "create", "*") {
			add(ClusterAdmin)
		}
	}
	return powers
}

func strOr(v any, def string) string {
	if s, ok := v.(string); ok && s != "" {
		return s
	}
	return def
}

// Build makes the graph from Kubernetes objects.
func Build(docs []k8s.Doc) *Graph {
	g := New()
	g.AddNode(Internet, "Internet")
	var workloads []k8s.Doc
	byRef := map[string]k8s.Doc{}
	for _, d := range docs {
		if d.PodSpec() != nil {
			workloads = append(workloads, d)
		}
		byRef[d.Ref()] = d
		kind := d.Kind()
		if kind == "" {
			kind = "?"
		}
		g.AddNode(d.Ref(), kind)
	}

	ingressTargets := map[string]bool{}
	for _, d := range docs {
		if d.Kind() != "Ingress" {
			continue
		}
		for _, r := range k8s.List(k8s.Get(d["spec"], "rules")) {
			for _, p := range k8s.List(k8s.Get(r, "http", "paths")) {
				if svc := k8s.Get(p, "backend", "service", "name"); k8s.Truthy(svc) {
					ingressTargets[fmt.Sprintf("Service/%s/%s", d.Namespace(), k8s.PyStr(svc))] = true
				}
			}
		}
	}
	for _, d := range docs {
		if d.Kind() != "Service" {
			continue
		}
		sref, spec := d.Ref(), k8s.Map(d["spec"])
		stype := "ClusterIP"
		if v, ok := spec["type"]; ok {
			stype = k8s.PyStr(v)
		}
		if stype == "LoadBalancer" || stype == "NodePort" {
			g.AddEdge(Internet, sref, stype)
		}
		if ingressTargets[sref] {
			g.AddEdge(Internet, sref, "Ingress")
		}
		sel := k8s.Map(spec["selector"])
		for _, w := range workloads {
			if w.Namespace() == d.Namespace() && selectorMatches(sel, w.PodLabels()) {
				g.AddEdge(sref, w.Ref(), "routes to")
			}
		}
	}

	for _, w := range workloads {
		wref, spec, ns := w.Ref(), w.PodSpec(), w.Namespace()
		saName := strOr(spec["serviceAccountName"], strOr(spec["serviceAccount"], "default"))
		sa := fmt.Sprintf("ServiceAccount/%s/%s", ns, saName)
		g.AddNode(sa, "ServiceAccount")
		if !k8s.IsFalse(spec["automountServiceAccountToken"]) {
			g.AddEdge(wref, sa, "holds token of")
		}
		var secrets []string
		seen := map[string]bool{}
		addSecret := func(v any) {
			if k8s.Truthy(v) {
				s := k8s.PyStr(v)
				if !seen[s] {
					seen[s] = true
					secrets = append(secrets, s)
				}
			}
		}
		for _, v := range k8s.List(spec["volumes"]) {
			if sv := k8s.Map(v)["secret"]; k8s.Truthy(sv) {
				addSecret(k8s.Map(sv)["secretName"])
			}
		}
		for _, c := range k8s.Containers(spec) {
			for _, e := range k8s.List(c["env"]) {
				addSecret(k8s.Get(e, "valueFrom", "secretKeyRef", "name"))
			}
			for _, ef := range k8s.List(c["envFrom"]) {
				addSecret(k8s.Get(ef, "secretRef", "name"))
			}
		}
		for _, s := range secrets {
			sid := fmt.Sprintf("Secret/%s/%s", ns, s)
			g.AddNode(sid, "Secret")
			g.AddEdge(wref, sid, "reads")
		}
		escape := k8s.Truthy(spec["hostPID"])
		for _, c := range k8s.Containers(spec) {
			escape = escape || k8s.Truthy(k8s.Get(c, "securityContext", "privileged"))
		}
		for _, v := range k8s.List(spec["volumes"]) {
			escape = escape || k8s.Truthy(k8s.Map(v)["hostPath"])
		}
		if escape {
			g.AddNode(NodeEscape, "Target")
			g.AddEdge(wref, NodeEscape, "can escape to")
		}
	}

	for _, w := range workloads {
		if rules.DBEngine(w) == "" {
			continue
		}
		wref, ns := w.Ref(), w.Namespace()
		data := fmt.Sprintf("Data/%s/%s", ns, w.Name())
		g.AddNode(data, "Data")
		g.AddEdge(wref, data, "stores")
		if !rules.Guarded(w, docs) {
			for _, other := range workloads {
				if other.Ref() != wref && other.Namespace() == ns && rules.DBEngine(other) == "" {
					g.AddEdge(other.Ref(), wref, "can connect to")
				}
			}
		}
	}

	for _, d := range docs {
		if d.Kind() != "RoleBinding" && d.Kind() != "ClusterRoleBinding" {
			continue
		}
		rr := k8s.Map(d["roleRef"])
		rname := k8s.Str(rr["name"])
		var powers []string
		if rname == "cluster-admin" {
			powers = []string{ClusterAdmin}
		} else {
			rkind := strOr(rr["kind"], "Role")
			rns := d.Namespace()
			if rkind == "ClusterRole" {
				rns = "_cluster"
			}
			if role, ok := byRef[fmt.Sprintf("%s/%s/%s", rkind, rns, k8s.PyStr(rr["name"]))]; ok {
				powers = rolePowers(role)
			}
		}
		for _, s := range k8s.List(d["subjects"]) {
			sm := k8s.Map(s)
			kind, name := k8s.Str(sm["kind"]), k8s.Str(sm["name"])
			sns := d.Namespace()
			if v, ok := sm["namespace"]; ok {
				sns = k8s.PyStr(v)
			}
			var src string
			anon := (kind == "Group" && name == "system:unauthenticated") || (kind == "User" && name == "system:anonymous")
			switch {
			case anon && !hasPrefix(rname, "system:"):
				src = Internet
			case kind == "ServiceAccount":
				src = fmt.Sprintf("ServiceAccount/%s/%s", sns, k8s.PyStr(sm["name"]))
				g.AddNode(src, "ServiceAccount")
			default:
				continue
			}
			for _, p := range powers {
				target := p
				if p != ClusterAdmin && p != NodeEscape {
					target = fmt.Sprintf("%s/%s", SecretsAll, sns)
				}
				g.AddNode(target, "Target")
				g.AddEdge(src, target, "is granted")
			}
		}
	}
	return g
}

func hasPrefix(s, p string) bool { return len(s) >= len(p) && s[:len(p)] == p }

// IsTarget reports whether a node kind is something an attacker wants.
func IsTarget(kind string) bool { return kind == "Secret" || kind == "Target" || kind == "Data" }

// AttackPaths returns every shortest-ish path from the internet to a target (breadth first).
func AttackPaths(g *Graph, max int) [][]string {
	var paths [][]string
	queue := [][]string{{Internet}}
	for len(queue) > 0 && len(paths) < max {
		path := queue[0]
		queue = queue[1:]
		for _, e := range g.Out(path[len(path)-1]) {
			if contains(path, e.Dst) {
				continue
			}
			next := append(append([]string{}, path...), e.Dst)
			if IsTarget(g.Nodes[e.Dst]) {
				paths = append(paths, next)
			} else {
				queue = append(queue, next)
			}
		}
	}
	return paths
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
