// Package respond fights back live: it turns open attack techniques into runtime defences.
//
//	KubeArmor (LSM)   block escape tools, raw sockets, package installs; audit shells and token reads
//	Tetragon (eBPF)   kill a process the moment it calls setns / init_module
//	NetworkPolicy     quarantine a compromised workload; limit egress against C2/exfiltration
//	WAF (CRS)         OWASP Core Rule Set in front of internet-facing services
//	Respawn           restart a compromised workload from its clean image (approval)
//
// Every object carries the technique it answers and its autonomy: auto (only blocks or watches), audit
// (observe first), approval (can break traffic or restarts things). Objects are validated on the mirror's
// real API server before anyone applies them.
package respond

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/mzpworkspace/securenetes/internal/intel"
	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

const label = "securenetes.io"

// WAFImage is the pinned OWASP CRS image.
const WAFImage = "owasp/modsecurity-crs:4-nginx-alpine-202411071011"

var nonName = regexp.MustCompile(`[^a-z0-9-]+`)

func name(parts ...string) string {
	s := strings.Trim(nonName.ReplaceAllString(strings.ToLower(strings.Join(parts, "-")), "-"), "-")
	if len(s) > 63 {
		s = s[:63]
	}
	return strings.TrimRight(s, "-")
}

type obj = map[string]any

func meta(n, ns, technique, autonomy, why string) obj {
	m := obj{"name": n,
		"labels":      obj{label + "/managed": "true", label + "/technique": strings.ReplaceAll(technique, ".", "-")},
		"annotations": obj{label + "/autonomy": autonomy, label + "/why": why}}
	if ns != "" {
		m["namespace"] = ns
	}
	return m
}

func labels(d k8s.Doc) obj {
	l := d.PodLabels()
	if l == nil {
		return obj{}
	}
	return l
}

func armor(d k8s.Doc, technique, autonomy, why string, spec obj) obj {
	body := obj{"selector": obj{"matchLabels": labels(d)}}
	for k, v := range spec {
		body[k] = v
	}
	return obj{"apiVersion": "security.kubearmor.com/v1", "kind": "KubeArmorPolicy",
		"metadata": meta(name("sn", technique, d.Name()), d.Namespace(), technique, autonomy, why), "spec": body}
}

func paths(ps ...string) []any {
	out := []any{}
	for _, p := range ps {
		out = append(out, obj{"path": p})
	}
	return out
}

func escapeBlock(d k8s.Doc) []obj {
	a := armor(d, "T1611", "auto", "container escape: block escape tools and kernel/host paths", obj{
		"process": obj{"matchPaths": paths("/usr/bin/nsenter", "/usr/sbin/chroot", "/usr/bin/unshare", "/bin/mount",
			"/usr/bin/mount", "/sbin/insmod", "/sbin/modprobe", "/usr/sbin/insmod", "/usr/sbin/modprobe")},
		"file": obj{"matchDirectories": []any{obj{"dir": "/proc/sys/", "recursive": true, "readOnly": true},
			obj{"dir": "/sys/", "recursive": true, "readOnly": true}}},
		"action": "Block"})
	kill := []any{obj{"matchActions": []any{obj{"action": "Sigkill"}}}}
	t := obj{"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicyNamespaced",
		"metadata": meta(name("sn", "t1611-kill", d.Name()), d.Namespace(), "T1611", "auto",
			"kill any process in this workload that joins another namespace or loads a module"),
		"spec": obj{"podSelector": obj{"matchLabels": labels(d)}, "kprobes": []any{
			obj{"call": "sys_setns", "syscall": true, "args": []any{obj{"index": 0, "type": "int"}}, "selectors": kill},
			obj{"call": "sys_init_module", "syscall": true, "selectors": kill}}}}
	return []obj{a, t}
}

func execGuard(d k8s.Doc) []obj {
	block := armor(d, "T1609", "auto", "no package installs or netcat inside a running container", obj{
		"process": obj{"matchPaths": paths("/usr/bin/apt", "/usr/bin/apt-get", "/sbin/apk", "/usr/bin/yum", "/usr/bin/dnf",
			"/usr/bin/nc", "/bin/nc", "/usr/bin/ncat")},
		"action": "Block"})
	block["metadata"].(obj)["name"] = name("sn", "t1609-block", d.Name())
	shells := armor(d, "T1059", "audit", "record every interactive shell; promote to Block after a clean week", obj{
		"process": obj{"matchPaths": paths("/bin/sh", "/bin/bash", "/bin/ash", "/bin/dash")}, "action": "Audit"})
	shells["metadata"].(obj)["name"] = name("sn", "t1059-audit", d.Name())
	return []obj{block, shells}
}

func tokenWatch(d k8s.Doc) []obj {
	return []obj{armor(d, "T1552.007", "audit", "who reads the service-account token", obj{
		"file":   obj{"matchDirectories": []any{obj{"dir": "/var/run/secrets/kubernetes.io/serviceaccount/", "recursive": true}}},
		"action": "Audit"})}
}

func rawSocket(d k8s.Doc) []obj {
	return []obj{armor(d, "T1040", "auto", "no raw sockets: stops sniffing and ARP/DNS spoofing", obj{
		"network": obj{"matchProtocols": []any{obj{"protocol": "raw"}}}, "action": "Block"})}
}

func egressLimit(d k8s.Doc) []obj {
	dns := obj{"to": []any{obj{"namespaceSelector": obj{}, "podSelector": obj{"matchLabels": obj{"k8s-app": "kube-dns"}}}},
		"ports": []any{obj{"protocol": "UDP", "port": 53}, obj{"protocol": "TCP", "port": 53}}}
	return []obj{{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": meta(name("sn", "egress", d.Name()), d.Namespace(), "T1071", "approval",
			"egress only to DNS and its own namespace: cuts C2 and exfiltration"),
		"spec": obj{"podSelector": obj{"matchLabels": labels(d)}, "policyTypes": []any{"Egress"},
			"egress": []any{dns, obj{"to": []any{obj{"podSelector": obj{}}}}}}}}
}

func waf(svc k8s.Doc) []obj {
	ns, n := svc.Namespace(), svc.Name()
	var port any = 80
	if ps := k8s.List(k8s.Get(svc["spec"], "ports")); len(ps) > 0 {
		if p, ok := k8s.Map(ps[0])["port"]; ok {
			port = p
		}
	}
	l := obj{label + "/waf": n}
	sc := obj{"allowPrivilegeEscalation": false, "runAsNonRoot": true, "capabilities": obj{"drop": []any{"ALL"}},
		"seccompProfile": obj{"type": "RuntimeDefault"}}
	deploy := obj{"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": meta(name("sn-waf", n), ns, "T1190", "approval",
			"OWASP CRS in front of an internet-facing service; switch DNS/LB to it to go live"),
		"spec": obj{"replicas": 2, "selector": obj{"matchLabels": l},
			"template": obj{"metadata": obj{"labels": l},
				"spec": obj{"automountServiceAccountToken": false,
					"securityContext": obj{"runAsNonRoot": true, "runAsUser": 101, "seccompProfile": obj{"type": "RuntimeDefault"}},
					"containers": []any{obj{"name": "waf", "image": WAFImage, "ports": []any{obj{"containerPort": 8080}},
						"env": []any{obj{"name": "BACKEND", "value": fmt.Sprintf("http://%s.%s.svc:%s", n, ns, k8s.PyStr(port))},
							obj{"name": "BLOCKING_PARANOIA", "value": "1"}, obj{"name": "MODSEC_RULE_ENGINE", "value": "On"}},
						"securityContext": sc,
						"resources":       obj{"requests": obj{"cpu": "100m", "memory": "128Mi"}, "limits": obj{"cpu": "1", "memory": "512Mi"}}}}}}}}
	s := obj{"apiVersion": "v1", "kind": "Service", "metadata": meta(name("sn-waf", n), ns, "T1190", "approval", "WAF entry point"),
		"spec": obj{"selector": l, "ports": []any{obj{"port": port, "targetPort": 8080}}}}
	return []obj{deploy, s}
}

// Quarantine cuts a compromised workload off the network (blocks only: safe automatically).
func Quarantine(d k8s.Doc) obj {
	return obj{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": meta(name("sn-quarantine", d.Name()), d.Namespace(), "respond", "auto",
			"quarantine: no traffic in or out; evidence stays in place"),
		"spec": obj{"podSelector": obj{"matchLabels": labels(d)}, "policyTypes": []any{"Ingress", "Egress"}}}
}

// Respawn is the restart plan for a compromised workload (approval).
type Respawn struct {
	Technique string   `json:"technique"`
	Autonomy  string   `json:"autonomy"`
	Workload  string   `json:"workload"`
	Steps     []string `json:"steps"`
}

func respawn(d k8s.Doc) Respawn {
	kind, ns, n := strings.ToLower(d.Kind()), d.Namespace(), d.Name()
	return Respawn{"respond", "approval", d.Ref(), []string{
		fmt.Sprintf("velociraptor: collect Linux.Triage from %s/%s pods (evidence first)", ns, n),
		fmt.Sprintf("kubectl -n %s rollout restart %s/%s", ns, kind, n),
		fmt.Sprintf("kubectl -n %s rollout status %s/%s --timeout=180s", ns, kind, n),
		fmt.Sprintf("remove NetworkPolicy sn-quarantine-%s after the new pods pass health checks", n)}}
}

type gen struct {
	name string
	fn   func(k8s.Doc) []obj
}

var defences = map[string]gen{
	"T1611": {"escape", escapeBlock}, "T1609": {"exec", execGuard}, "T1552.007": {"token", tokenWatch},
	"T1040": {"raw", rawSocket}, "T1071": {"egress", egressLimit}, "T1048": {"egress", egressLimit},
}

// Plan of runtime defences.
type Plan struct {
	Objects    []obj     `json:"objects"`
	Respond    []Respawn `json:"respond"`
	Techniques []string  `json:"techniques"`
}

// UnknownWorkload is returned for a compromised ref that is not a workload.
type UnknownWorkload string

func (u UnknownWorkload) Error() string { return string(u) }

// Build makes runtime defences for every open technique on every workload it reaches, plus quarantine and
// respawn for workloads known to be compromised (refs like Deployment/shop/web).
func Build(docs []k8s.Doc, compromised []string) (Plan, error) {
	byRef := map[string]k8s.Doc{}
	for _, d := range docs {
		byRef[d.Ref()] = d
	}
	p := Plan{Objects: []obj{}, Respond: []Respawn{}, Techniques: []string{}}
	seen := map[[2]string]bool{}
	for _, row := range intel.Analyze(rules.Scan(docs, nil)) {
		if row.Status != "open" {
			continue
		}
		for _, hit := range row.EnabledBy {
			d, ok := byRef[hit.Resource]
			if !ok {
				continue
			}
			if g, ok := defences[row.ID]; ok && d.PodSpec() != nil && len(d.PodLabels()) > 0 {
				if k := [2]string{g.name, d.Ref()}; !seen[k] {
					seen[k] = true
					p.Objects = append(p.Objects, g.fn(d)...)
				}
			}
			t := k8s.Str(k8s.Get(d["spec"], "type"))
			if row.ID == "T1190" && d.Kind() == "Service" && (t == "LoadBalancer" || t == "NodePort") {
				if k := [2]string{"waf", d.Ref()}; !seen[k] {
					seen[k] = true
					p.Objects = append(p.Objects, waf(d)...)
				}
			}
		}
	}
	for _, r := range compromised {
		d, ok := byRef[r]
		if !ok || d.PodSpec() == nil {
			return p, UnknownWorkload(r)
		}
		p.Objects = append(p.Objects, Quarantine(d))
		p.Respond = append(p.Respond, respawn(d))
	}
	set := map[string]bool{}
	for _, o := range p.Objects {
		set[o["metadata"].(obj)["labels"].(obj)[label+"/technique"].(string)] = true
	}
	for t := range set {
		p.Techniques = append(p.Techniques, t)
	}
	sort.Strings(p.Techniques)
	return p, nil
}

// Autonomy of a generated object.
func Autonomy(o map[string]any) string {
	return o["metadata"].(obj)["annotations"].(obj)[label+"/autonomy"].(string)
}

// AsDocs converts plan objects for writing / dry runs.
func AsDocs(objs []obj) []k8s.Doc {
	out := make([]k8s.Doc, len(objs))
	for i, o := range objs {
		out[i] = k8s.Doc(o)
	}
	return out
}
