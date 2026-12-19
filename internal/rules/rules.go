// Package rules holds Securenetes' deterministic security rules. Same input, same findings: each rule is
// checked by golden files (testdata/golden) and real-world repos (CI job realworld).
package rules

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/mzpworkspace/securenetes/internal/k8s"
)

// SeverityOrder ranks severities.
var SeverityOrder = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// DangerousCaps are capabilities that hand over the node.
var DangerousCaps = map[string]bool{"SYS_ADMIN": true, "NET_ADMIN": true, "SYS_PTRACE": true, "SYS_MODULE": true,
	"ALL": true, "NET_RAW": true, "DAC_READ_SEARCH": true}

var SecretName = regexp.MustCompile(`(?i)(PASS(WORD)?|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)`)

// Finding is one hole.
type Finding struct {
	RuleID   string `json:"rule_id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Resource string `json:"resource"`
	Detail   string `json:"detail"`
	Fixable  bool   `json:"fixable"`
	Solution string `json:"solution"`
	Source   string `json:"source"`

	// What the scanner named it besides its own id (outside scanners; empty when it named nothing):
	CWE     string `json:"cwe,omitempty"`     // the weakness, e.g. CWE-89
	Aliases string `json:"aliases,omitempty"` // the same bug's other advisory ids, ", " between (a CVE's GHSA and the other way round)

	// What attackers do with it, when it names a CVE (rules.MarkExploited; empty when nothing was checked):
	CVE        string  `json:"cve,omitempty"`             // its most exploited CVE, the one the marks below are about
	Exploited  bool    `json:"exploited,omitempty"`       // CISA KEV: exploited in the wild
	Ransomware bool    `json:"ransomware,omitempty"`      // CISA KEV: known use in ransomware campaigns
	EPSS       float64 `json:"epss,omitempty"`            // FIRST EPSS: chance of exploitation in the next 30 days (0-1)
	EPSSRank   float64 `json:"epss_percentile,omitempty"` // share of all scored CVEs at or below that chance (0-1)
}

// Rule = check (+ optional fix).
type Rule struct {
	ID, Title, Severity, Solution string
	Scope                         string // "object" or "cluster" (needs other objects to judge)
	Check                         func(d k8s.Doc, all []k8s.Doc) []string
	Fix                           func(d k8s.Doc)
}

// ---------- helpers ----------

func sc(c map[string]any) map[string]any { return k8s.Map(c["securityContext"]) }

func ensureSC(c map[string]any) map[string]any {
	m := k8s.Map(c["securityContext"])
	if m == nil {
		m = map[string]any{}
		c["securityContext"] = m
	}
	return m
}

func cname(c map[string]any) string {
	if n, ok := c["name"]; ok {
		return k8s.PyStr(n)
	}
	return "?"
}

func perContainer(pred func(c map[string]any) bool, msg string) func(k8s.Doc, []k8s.Doc) []string {
	return func(d k8s.Doc, _ []k8s.Doc) []string {
		spec := d.PodSpec()
		if spec == nil {
			return nil
		}
		var out []string
		for _, c := range k8s.Containers(spec) {
			if pred(c) {
				out = append(out, strings.ReplaceAll(msg, "{name}", cname(c)))
			}
		}
		return out
	}
}

func fixContainers(mut func(c map[string]any)) func(k8s.Doc) {
	return func(d k8s.Doc) {
		if spec := d.PodSpec(); spec != nil {
			for _, c := range k8s.Containers(spec) {
				mut(c)
			}
		}
	}
}

// ImageTag returns "digest", the tag, or "" when there is none.
func ImageTag(image string) string {
	if strings.Contains(image, "@sha256:") {
		return "digest"
	}
	last := image[strings.LastIndex(image, "/")+1:]
	if i := strings.Index(last, ":"); i >= 0 {
		return last[i+1:]
	}
	return ""
}

func capsAdded(c map[string]any) map[string]bool {
	out := map[string]bool{}
	for _, x := range k8s.List(k8s.Get(sc(c), "capabilities", "add")) {
		out[strings.ToUpper(k8s.PyStr(x))] = true
	}
	return out
}

// ---------- checks ----------

func noRoot(d k8s.Doc, _ []k8s.Doc) []string {
	spec := d.PodSpec()
	if spec == nil {
		return nil
	}
	podLevel := k8s.IsTrue(k8s.Get(spec, "securityContext", "runAsNonRoot"))
	var out []string
	for _, c := range k8s.Containers(spec) {
		s := sc(c)
		ok := k8s.IsTrue(s["runAsNonRoot"]) || (podLevel && !k8s.IsFalse(s["runAsNonRoot"]))
		if uid, isInt := s["runAsUser"].(int); !ok || (isInt && uid == 0) {
			out = append(out, fmt.Sprintf("container '%s' may run as root", cname(c)))
		}
	}
	return out
}

func hostPath(d k8s.Doc, _ []k8s.Doc) []string {
	spec := d.PodSpec()
	if spec == nil {
		return nil
	}
	var out []string
	for _, v := range k8s.List(spec["volumes"]) {
		vm := k8s.Map(v)
		if hp := vm["hostPath"]; k8s.Truthy(hp) {
			out = append(out, fmt.Sprintf("volume '%s' mounts host path %s", k8s.PyStr(vm["name"]), k8s.PyStr(k8s.Map(hp)["path"])))
		}
	}
	return out
}

func hostNS(d k8s.Doc, _ []k8s.Doc) []string {
	spec := d.PodSpec()
	if spec == nil {
		return nil
	}
	var out []string
	for _, k := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if k8s.Truthy(spec[k]) {
			out = append(out, k+": true shares the node's namespace")
		}
	}
	return out
}

func unpinned(d k8s.Doc, _ []k8s.Doc) []string {
	spec := d.PodSpec()
	if spec == nil {
		return nil
	}
	var out []string
	for _, c := range k8s.Containers(spec) {
		img, _ := c["image"].(string)
		if t := ImageTag(img); t == "" || t == "latest" {
			out = append(out, fmt.Sprintf("container '%s' image '%s' is not pinned", cname(c), k8s.PyStr(c["image"])))
		}
	}
	return out
}

func plainSecretEnv(d k8s.Doc, _ []k8s.Doc) []string {
	spec := d.PodSpec()
	if spec == nil {
		return nil
	}
	var out []string
	for _, c := range k8s.Containers(spec) {
		for _, e := range k8s.List(c["env"]) {
			em := k8s.Map(e)
			if val, has := em["value"]; has && k8s.Truthy(val) && SecretName.MatchString(k8s.Str(em["name"])) {
				out = append(out, fmt.Sprintf("container '%s' env '%s' holds a literal secret", cname(c), k8s.PyStr(em["name"])))
			}
		}
	}
	return out
}

func automount(d k8s.Doc, _ []k8s.Doc) []string {
	spec := d.PodSpec()
	if spec == nil || k8s.IsFalse(spec["automountServiceAccountToken"]) {
		return nil
	}
	return []string{"service account token is auto-mounted"}
}

func contains(l []any, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func wildcardRole(d k8s.Doc, _ []k8s.Doc) []string {
	if d.Kind() != "Role" && d.Kind() != "ClusterRole" {
		return nil
	}
	var out []string
	for _, r := range k8s.List(d["rules"]) {
		rm := k8s.Map(r)
		verbs, res := k8s.List(rm["verbs"]), k8s.List(rm["resources"])
		if contains(verbs, "*") || contains(res, "*") {
			out = append(out, fmt.Sprintf("rule grants wildcard verbs/resources %s on %s",
				k8s.PyRepr(orNone(rm, "verbs")), k8s.PyRepr(orNone(rm, "resources"))))
		}
	}
	return out
}

func orNone(m map[string]any, k string) any {
	if v, ok := m[k]; ok {
		return v
	}
	return nil
}

func clusterAdmin(d k8s.Doc, _ []k8s.Doc) []string {
	if d.Kind() != "RoleBinding" && d.Kind() != "ClusterRoleBinding" {
		return nil
	}
	if k8s.Get(d["roleRef"], "name") != "cluster-admin" {
		return nil
	}
	var subs []string
	for _, s := range k8s.List(d["subjects"]) {
		sm := k8s.Map(s)
		subs = append(subs, k8s.PyStr(orNone(sm, "kind"))+"/"+k8s.PyStr(orNone(sm, "name")))
	}
	who := strings.Join(subs, ", ")
	if who == "" {
		who = "nobody"
	}
	return []string{"binds cluster-admin to " + who}
}

func exposedService(d k8s.Doc, _ []k8s.Doc) []string {
	if d.Kind() != "Service" {
		return nil
	}
	t := "ClusterIP"
	if v, ok := k8s.Map(d["spec"])["type"]; ok {
		t = k8s.PyStr(v)
	}
	if t == "LoadBalancer" || t == "NodePort" {
		return []string{fmt.Sprintf("type %s exposes the service outside the cluster", t)}
	}
	return nil
}

func missingNetpol(d k8s.Doc, all []k8s.Doc) []string {
	if d.PodSpec() == nil {
		return nil
	}
	ns := d.Namespace()
	if index(all).nsNetpol[ns] {
		return nil
	}
	return []string{fmt.Sprintf("namespace '%s' has no NetworkPolicy; all pod traffic is allowed", ns)}
}

// ---------- fixes ----------

func fixNoRoot(c map[string]any) {
	s := ensureSC(c)
	s["runAsNonRoot"] = true
	if uid, ok := s["runAsUser"].(int); ok && uid == 0 {
		s["runAsUser"] = 10001
	}
}

func fixHostNS(d k8s.Doc) {
	if spec := d.PodSpec(); spec != nil {
		for _, k := range []string{"hostNetwork", "hostPID", "hostIPC"} {
			if k8s.Truthy(spec[k]) {
				spec[k] = false
			}
		}
	}
}

func fixLimits(c map[string]any) {
	res := k8s.Map(c["resources"])
	if res == nil {
		res = map[string]any{}
		c["resources"] = res
	}
	lim := k8s.Map(res["limits"])
	if lim == nil {
		lim = map[string]any{}
		res["limits"] = lim
	}
	if _, ok := lim["cpu"]; !ok {
		lim["cpu"] = "500m"
	}
	if _, ok := lim["memory"]; !ok {
		lim["memory"] = "512Mi"
	}
}

func fixCaps(c map[string]any) {
	s := ensureSC(c)
	caps := k8s.Map(s["capabilities"])
	if caps == nil {
		caps = map[string]any{}
		s["capabilities"] = caps
	}
	var keep []any
	for _, x := range k8s.List(caps["add"]) {
		if !DangerousCaps[strings.ToUpper(k8s.PyStr(x))] {
			keep = append(keep, x)
		}
	}
	if len(keep) > 0 {
		caps["add"] = keep
	} else {
		delete(caps, "add")
	}
	caps["drop"] = []any{"ALL"}
}

func setSC(key string, val any) func(map[string]any) {
	return func(c map[string]any) { ensureSC(c)[key] = val }
}

func noLimits(c map[string]any) bool {
	lim := k8s.Map(k8s.Get(c, "resources", "limits"))
	return !k8s.Truthy(lim["memory"]) || !k8s.Truthy(lim["cpu"])
}

// Base is SN001-SN015.
var Base = []*Rule{
	{ID: "SN001", Title: "Privileged container", Severity: "critical",
		Check:    perContainer(func(c map[string]any) bool { return k8s.IsTrue(sc(c)["privileged"]) }, "container '{name}' is privileged"),
		Fix:      fixContainers(setSC("privileged", false)),
		Solution: "Set securityContext.privileged: false (auto-fix)."},
	{ID: "SN002", Title: "Privilege escalation allowed", Severity: "medium",
		Check: perContainer(func(c map[string]any) bool { return !k8s.IsFalse(sc(c)["allowPrivilegeEscalation"]) },
			"container '{name}' allows privilege escalation"),
		Fix:      fixContainers(setSC("allowPrivilegeEscalation", false)),
		Solution: "Set securityContext.allowPrivilegeEscalation: false (auto-fix)."},
	{ID: "SN003", Title: "May run as root", Severity: "medium", Check: noRoot, Fix: fixContainers(fixNoRoot),
		Solution: "Set runAsNonRoot: true and a non-zero runAsUser; build the image with a non-root USER (auto-fix)."},
	{ID: "SN004", Title: "hostPath volume", Severity: "high", Check: hostPath,
		Solution: "Replace hostPath with a PersistentVolumeClaim, emptyDir or ConfigMap."},
	{ID: "SN005", Title: "Host namespaces shared", Severity: "high", Check: hostNS, Fix: fixHostNS,
		Solution: "Set hostNetwork, hostPID and hostIPC to false (auto-fix)."},
	{ID: "SN006", Title: "Unpinned image tag", Severity: "low", Check: unpinned,
		Solution: "Pin the image to a version tag or, better, an @sha256 digest."},
	{ID: "SN007", Title: "No resource limits", Severity: "low",
		Check: perContainer(noLimits, "container '{name}' has no cpu/memory limits"), Fix: fixContainers(fixLimits),
		Solution: "Add resources.limits for cpu and memory (auto-fix starts at 500m / 512Mi)."},
	{ID: "SN008", Title: "Writable root filesystem", Severity: "low",
		Check: perContainer(func(c map[string]any) bool { return !k8s.IsTrue(sc(c)["readOnlyRootFilesystem"]) },
			"container '{name}' root filesystem is writable"),
		Fix:      fixContainers(setSC("readOnlyRootFilesystem", true)),
		Solution: "Set readOnlyRootFilesystem: true; mount an emptyDir where the app writes (auto-fix)."},
	{ID: "SN009", Title: "Dangerous capabilities", Severity: "high",
		Check: perContainer(func(c map[string]any) bool {
			for k := range capsAdded(c) {
				if DangerousCaps[k] {
					return true
				}
			}
			return false
		}, "container '{name}' adds dangerous Linux capabilities"),
		Fix: fixContainers(fixCaps), Solution: "Drop ALL capabilities and add back only what the app needs (auto-fix)."},
	{ID: "SN010", Title: "Secret in plain env", Severity: "high", Check: plainSecretEnv,
		Solution: "Move the value into a Secret object and read it with env.valueFrom.secretKeyRef."},
	{ID: "SN011", Title: "Token auto-mount", Severity: "medium", Check: automount,
		Fix: func(d k8s.Doc) {
			if spec := d.PodSpec(); spec != nil {
				spec["automountServiceAccountToken"] = false
			}
		},
		Solution: "Set automountServiceAccountToken: false unless the app calls the Kubernetes API (auto-fix)."},
	{ID: "SN012", Title: "Wildcard RBAC", Severity: "high", Check: wildcardRole,
		Solution: "List exact verbs and resources instead of '*'."},
	{ID: "SN013", Title: "cluster-admin binding", Severity: "critical", Check: clusterAdmin,
		Solution: "Bind a narrow Role instead of cluster-admin."},
	{ID: "SN014", Title: "Externally exposed service", Severity: "medium", Check: exposedService,
		Solution: "Use ClusterIP behind an Ingress with TLS and auth, or set loadBalancerSourceRanges."},
	{ID: "SN015", Title: "No NetworkPolicy", Severity: "medium", Check: missingNetpol, Scope: "cluster",
		Solution: "Add a default-deny NetworkPolicy to the namespace, then allow only needed traffic."},
}

// All rules known to the Go engine, in the Python engine's order.
var All = append(append(append([]*Rule{}, Base...), KRules...), MoreRules...)

// ByID finds a rule by its id.
var ByID = func() map[string]*Rule {
	m := map[string]*Rule{}
	for _, r := range All {
		m[r.ID] = r
	}
	return m
}()

// Scan runs rules over docs and sorts findings like the Python engine (severity desc, rule, resource; stable).
func Scan(docs []k8s.Doc, rules []*Rule) []Finding {
	if rules == nil {
		rules = All
	}
	var out []Finding
	for _, d := range docs {
		for _, r := range rules {
			for _, detail := range r.Check(d, docs) {
				out = append(out, Finding{RuleID: r.ID, Title: r.Title, Severity: r.Severity, Resource: d.Ref(), Detail: detail,
					Fixable: r.Fix != nil, Solution: r.Solution, Source: d.Source()})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if SeverityOrder[a.Severity] != SeverityOrder[b.Severity] {
			return SeverityOrder[a.Severity] > SeverityOrder[b.Severity]
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Resource < b.Resource
	})
	return out
}
