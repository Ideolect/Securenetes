package rules

// SN016-SN034: the rest of the OWASP Kubernetes Top 10, ported from engine/securenetes/rules_k.py.

import (
	"fmt"
	"path"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/go/internal/k8s"
)

var safeSeccomp = map[string]bool{"RuntimeDefault": true, "Localhost": true}

var safeSysctls = map[string]bool{"kernel.shm_rmid_forced": true, "net.ipv4.ip_local_port_range": true,
	"net.ipv4.ip_unprivileged_port_start": true, "net.ipv4.tcp_syncookies": true, "net.ipv4.ping_group_range": true,
	"net.ipv4.ip_local_reserved_ports": true, "net.ipv4.tcp_keepalive_time": true, "net.ipv4.tcp_fin_timeout": true,
	"net.ipv4.tcp_keepalive_intvl": true, "net.ipv4.tcp_keepalive_probes": true}

func seccompType(scm map[string]any) any {
	return k8s.Get(scm, "seccompProfile", "type")
}

func isSafeSeccomp(v any) bool { s, ok := v.(string); return ok && safeSeccomp[s] }

func seccomp(d k8s.Doc, _ []k8s.Doc) []string {
	spec := d.PodSpec()
	if spec == nil {
		return nil
	}
	pod := seccompType(k8s.Map(spec["securityContext"]))
	var out []string
	for _, c := range k8s.Containers(spec) {
		eff := seccompType(sc(c))
		if !k8s.Truthy(eff) {
			eff = pod
		}
		if !isSafeSeccomp(eff) {
			why := "no seccomp profile"
			if eff == "Unconfined" {
				why = "Unconfined"
			}
			out = append(out, fmt.Sprintf("container '%s' runs with %s (all syscalls allowed)", cname(c), why))
		}
	}
	return out
}

func fixSeccomp(d k8s.Doc) {
	spec := d.PodSpec()
	if spec == nil {
		return
	}
	psc := k8s.Map(spec["securityContext"])
	if psc == nil {
		psc = map[string]any{}
		spec["securityContext"] = psc
	}
	psc["seccompProfile"] = map[string]any{"type": "RuntimeDefault"}
	for _, c := range k8s.Containers(spec) {
		if t := seccompType(sc(c)); t != nil && !isSafeSeccomp(t) {
			ensureSC(c)["seccompProfile"] = map[string]any{"type": "RuntimeDefault"}
		}
	}
}

func hostPort(d k8s.Doc, _ []k8s.Doc) []string {
	spec := d.PodSpec()
	if spec == nil {
		return nil
	}
	var out []string
	for _, c := range k8s.Containers(spec) {
		for _, p := range k8s.List(c["ports"]) {
			if hp := k8s.Map(p)["hostPort"]; k8s.Truthy(hp) {
				out = append(out, fmt.Sprintf("container '%s' binds host port %s", cname(c), k8s.PyStr(hp)))
			}
		}
	}
	return out
}

func kernel(d k8s.Doc, _ []k8s.Doc) []string {
	spec := d.PodSpec()
	if spec == nil {
		return nil
	}
	var out []string
	for _, c := range k8s.Containers(spec) {
		if sc(c)["procMount"] == "Unmasked" {
			out = append(out, fmt.Sprintf("container '%s' uses procMount: Unmasked", cname(c)))
		}
	}
	for _, s := range k8s.List(k8s.Get(spec, "securityContext", "sysctls")) {
		name := k8s.Map(s)["name"]
		if n, ok := name.(string); !ok || !safeSysctls[n] {
			out = append(out, fmt.Sprintf("unsafe sysctl '%s' changes the node kernel", k8s.PyStr(name)))
		}
	}
	return out
}

// ---------- K03 ----------

func strSet(l []any) map[string]bool {
	out := map[string]bool{}
	for _, x := range l {
		if s, ok := x.(string); ok {
			out[s] = true
		}
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func reprStrings(l []string) string {
	a := make([]any, len(l))
	for i, s := range l {
		a[i] = s
	}
	return k8s.PyRepr(a)
}

func rbacEscalation(d k8s.Doc, _ []k8s.Doc) []string {
	if d.Kind() != "Role" && d.Kind() != "ClusterRole" {
		return nil
	}
	var out []string
	for _, r := range k8s.List(d["rules"]) {
		rm := k8s.Map(r)
		verbs, res := strSet(k8s.List(rm["verbs"])), strSet(k8s.List(rm["resources"]))
		if verbs["*"] || res["*"] {
			continue // SN012 reports wildcards
		}
		esc := map[string]bool{}
		for _, v := range []string{"escalate", "bind", "impersonate"} {
			if verbs[v] {
				esc[v] = true
			}
		}
		if len(esc) > 0 {
			out = append(out, fmt.Sprintf("can %s on %s: grants itself more power",
				strings.Join(sortedKeys(esc), "/"), reprStrings(sortedKeys(res))))
		}
		if res["pods"] && verbs["create"] {
			out = append(out, "can create pods: may start a privileged pod and take the node")
		}
		if (res["pods/exec"] || res["pods/attach"]) && (verbs["create"] || verbs["get"]) {
			out = append(out, "can exec into pods: runs commands with every pod's identity")
		}
		if res["nodes/proxy"] {
			out = append(out, "has nodes/proxy: reaches the kubelet API directly")
		}
		if res["serviceaccounts/token"] && verbs["create"] {
			out = append(out, "can mint service account tokens: becomes any service account")
		}
	}
	return out
}

func anonymousBinding(d k8s.Doc, _ []k8s.Doc) []string {
	if d.Kind() != "RoleBinding" && d.Kind() != "ClusterRoleBinding" {
		return nil
	}
	role := ""
	if v := k8s.Map(d["roleRef"])["name"]; k8s.Truthy(v) {
		role = k8s.PyStr(v)
	}
	if strings.HasPrefix(role, "system:") {
		return nil
	}
	var out []string
	for _, s := range k8s.List(d["subjects"]) {
		sm := k8s.Map(s)
		kind, name := sm["kind"], sm["name"]
		anon := (kind == "Group" && name == "system:unauthenticated") || (kind == "User" && name == "system:anonymous") ||
			(kind == "Group" && name == "system:authenticated")
		if anon {
			out = append(out, fmt.Sprintf("grants role '%s' to %s (anyone who can reach the API)", role, k8s.PyStr(name)))
		}
	}
	return out
}

// ---------- K04 ----------

const psa = "pod-security.kubernetes.io/"

var systemNS = map[string]bool{"kube-system": true, "kube-public": true, "kube-node-lease": true}

func psaCheck(d k8s.Doc, _ []k8s.Doc) []string {
	if d.Kind() != "Namespace" {
		return nil
	}
	meta := k8s.Map(d["metadata"])
	if n, ok := meta["name"].(string); ok && systemNS[n] {
		return nil
	}
	level := k8s.Map(meta["labels"])[psa+"enforce"]
	if level == "baseline" || level == "restricted" {
		return nil
	}
	shown := "unset"
	if k8s.Truthy(level) {
		shown = k8s.PyStr(level)
	}
	return []string{fmt.Sprintf("namespace has Pod Security Admission enforce=%s; any pod spec is accepted", shown)}
}

func fixPSA(d k8s.Doc) {
	meta := k8s.Map(d["metadata"])
	if meta == nil {
		meta = map[string]any{}
		d["metadata"] = meta
	}
	labels := k8s.Map(meta["labels"])
	if labels == nil {
		labels = map[string]any{}
		meta["labels"] = labels
	}
	labels[psa+"enforce"] = "baseline"
	for _, k := range []string{"warn", "audit"} {
		if _, ok := labels[psa+k]; !ok {
			labels[psa+k] = "restricted"
		}
	}
}

// ---------- control plane ----------

// ComponentFlags returns the --flags of a control-plane container (static pod), or nil if it is not that component.
func ComponentFlags(d k8s.Doc, component string) map[string]string {
	spec := d.PodSpec()
	if spec == nil {
		return nil
	}
	imgRe := regexp.MustCompile("/" + regexp.QuoteMeta(component) + ":")
	for _, c := range k8s.Containers(spec) {
		var argv []string
		for _, x := range append(append([]any{}, k8s.List(c["command"])...), k8s.List(c["args"])...) {
			argv = append(argv, k8s.PyStr(x))
		}
		image := ""
		if v, ok := c["image"]; ok {
			image = k8s.PyStr(v)
		}
		if !((len(argv) > 0 && posixName(argv[0]) == component) || imgRe.MatchString(image)) {
			continue
		}
		flags := map[string]string{}
		for _, a := range argv {
			if strings.HasPrefix(a, "--") {
				k, v, eq := strings.Cut(a[2:], "=")
				if !eq {
					v = "true"
				}
				flags[k] = v
			}
		}
		return flags
	}
	return nil
}

func posixName(p string) string {
	p = strings.TrimRight(p, "/")
	if p == "" {
		return ""
	}
	return path.Base(p)
}

func flag(f map[string]string, k, def string) string {
	if v, ok := f[k]; ok {
		return v
	}
	return def
}

func auditFlags(d k8s.Doc, _ []k8s.Doc) []string {
	f := ComponentFlags(d, "kube-apiserver")
	if f == nil {
		return nil
	}
	var out []string
	for _, k := range []string{"audit-log-path", "audit-policy-file"} {
		if f[k] == "" {
			out = append(out, fmt.Sprintf("kube-apiserver has no --%s: API actions are not recorded", k))
		}
	}
	return out
}

func auditPolicy(d k8s.Doc, _ []k8s.Doc) []string {
	api := ""
	if v, ok := d["apiVersion"]; ok {
		api = k8s.PyStr(v)
	}
	if d.Kind() != "Policy" || !strings.HasPrefix(api, "audit.k8s.io") {
		return nil
	}
	rules := k8s.List(d["rules"])
	allNone := true
	for _, r := range rules {
		lvl, ok := k8s.Map(r)["level"]
		if !ok {
			lvl = "None"
		}
		if lvl != "None" {
			allNone = false
		}
	}
	if len(rules) == 0 || allNone {
		return []string{"audit policy records nothing (every rule is level None)"}
	}
	return nil
}

func apiserverAuth(d k8s.Doc, _ []k8s.Doc) []string {
	f := ComponentFlags(d, "kube-apiserver")
	if f == nil {
		return nil
	}
	var out []string
	if flag(f, "anonymous-auth", "true") != "false" {
		out = append(out, "kube-apiserver allows anonymous requests (--anonymous-auth is not false)")
	}
	for _, k := range []string{"token-auth-file", "basic-auth-file"} {
		if f[k] != "" {
			out = append(out, fmt.Sprintf("kube-apiserver uses --%s: static, never-expiring credentials", k))
		}
	}
	return out
}

func longLivedCreds(d k8s.Doc, _ []k8s.Doc) []string {
	switch d.Kind() {
	case "Secret":
		if d["type"] == "kubernetes.io/service-account-token" {
			return []string{"legacy service account token Secret: a credential that never expires"}
		}
	case "Config":
		var out []string
		for _, u := range k8s.List(d["users"]) {
			um := k8s.Map(u)
			cred := k8s.Map(um["user"])
			for _, k := range []string{"token", "password", "client-key-data"} {
				if k8s.Truthy(cred[k]) {
					out = append(out, fmt.Sprintf("kubeconfig user '%s' embeds a %s in the file", k8s.PyStr(um["name"]), k))
				}
			}
		}
		return out
	}
	return nil
}

// ---------- K07 ----------

func anyCIDR(v any) bool { return v == "0.0.0.0/0" || v == "::/0" }

// PeerIsAny reports whether a NetworkPolicy peer matches every source.
func PeerIsAny(p map[string]any) bool {
	if len(p) == 0 {
		return true
	}
	if ns, ok := p["namespaceSelector"]; ok {
		if m, isMap := ns.(map[string]any); isMap && len(m) == 0 && !k8s.Truthy(p["podSelector"]) {
			return true
		}
	}
	block := k8s.Map(p["ipBlock"])
	return anyCIDR(block["cidr"]) && !k8s.Truthy(block["except"])
}

func peersAny(peers any) bool {
	if !k8s.Truthy(peers) {
		return true
	}
	for _, p := range k8s.List(peers) {
		if PeerIsAny(k8s.Map(p)) {
			return true
		}
	}
	return false
}

func netpolOpen(d k8s.Doc, _ []k8s.Doc) []string {
	if d.Kind() != "NetworkPolicy" {
		return nil
	}
	spec := k8s.Map(d["spec"])
	var out []string
	for _, r := range k8s.List(spec["ingress"]) {
		if peersAny(k8s.Map(r)["from"]) {
			out = append(out, "ingress rule accepts traffic from any source")
			break
		}
	}
	for _, r := range k8s.List(spec["egress"]) {
		for _, p := range k8s.List(k8s.Map(r)["to"]) {
			block := k8s.Map(k8s.Map(p)["ipBlock"])
			if anyCIDR(block["cidr"]) && !contains(k8s.List(block["except"]), "169.254.169.254/32") {
				out = append(out, "egress to 0.0.0.0/0 includes the cloud metadata IP 169.254.169.254")
			}
		}
	}
	return out
}

// ---------- K08 ----------

func secretInGit(d k8s.Doc, _ []k8s.Doc) []string {
	if d.Kind() != "Secret" || d["type"] == "kubernetes.io/service-account-token" {
		return nil
	}
	keys := map[string]bool{}
	for _, field := range []string{"data", "stringData"} {
		for k := range k8s.Map(d[field]) {
			keys[k] = true
		}
	}
	if len(keys) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("Secret with values %s is stored in the manifests (base64 is not encryption)",
		reprStrings(sortedKeys(keys)))}
}

func secretInConfigMap(d k8s.Doc, _ []k8s.Doc) []string {
	if d.Kind() != "ConfigMap" {
		return nil
	}
	data := k8s.Map(d["data"])
	var out []string
	for _, k := range k8s.Keys(data) {
		if k8s.Truthy(data[k]) && secretName.MatchString(k) {
			out = append(out, fmt.Sprintf("ConfigMap key '%s' looks like a secret; ConfigMaps are readable by many roles", k))
		}
	}
	return out
}

// ---------- K09 ----------

func apiserverHardening(d k8s.Doc, _ []k8s.Doc) []string {
	f := ComponentFlags(d, "kube-apiserver")
	if f == nil {
		return nil
	}
	var out []string
	for _, m := range strings.Split(flag(f, "authorization-mode", "AlwaysAllow"), ",") {
		if m == "AlwaysAllow" {
			out = append(out, "--authorization-mode allows every request (AlwaysAllow)")
			break
		}
	}
	if ip := flag(f, "insecure-port", "0"); ip != "0" {
		out = append(out, fmt.Sprintf("--insecure-port=%s serves the API without auth or TLS", ip))
	}
	if flag(f, "profiling", "true") != "false" {
		out = append(out, "--profiling is on: leaks internals over /debug/pprof")
	}
	nr := false
	for _, p := range strings.Split(f["enable-admission-plugins"], ",") {
		nr = nr || p == "NodeRestriction"
	}
	if !nr {
		out = append(out, "NodeRestriction admission plugin is off: a node can edit other nodes")
	}
	if f["encryption-provider-config"] == "" {
		out = append(out, "no --encryption-provider-config: Secrets are stored unencrypted in etcd")
	}
	return out
}

func kubeletConfig(d k8s.Doc, _ []k8s.Doc) []string {
	if d.Kind() != "KubeletConfiguration" {
		return nil
	}
	authn := k8s.Map(d["authentication"])
	var out []string
	if k8s.IsTrue(k8s.Get(authn, "anonymous", "enabled")) {
		out = append(out, "kubelet accepts anonymous requests")
	}
	if k8s.IsFalse(k8s.Get(authn, "webhook", "enabled")) {
		out = append(out, "kubelet does not check tokens with the API server (webhook auth off)")
	}
	if k8s.Get(d["authorization"], "mode") == "AlwaysAllow" {
		out = append(out, "kubelet authorization mode is AlwaysAllow")
	}
	if k8s.Truthy(d["readOnlyPort"]) {
		out = append(out, fmt.Sprintf("kubelet read-only port %s is open without auth", k8s.PyStr(d["readOnlyPort"])))
	}
	return out
}

func etcdCheck(d k8s.Doc, _ []k8s.Doc) []string {
	f := ComponentFlags(d, "etcd")
	if f == nil {
		return nil
	}
	var out []string
	if f["cert-file"] == "" {
		out = append(out, "etcd serves clients without TLS")
	}
	if f["client-cert-auth"] != "true" {
		out = append(out, "etcd does not require client certificates: anyone reaching it reads every Secret")
	}
	if f["peer-client-cert-auth"] != "true" {
		out = append(out, "etcd peers are not authenticated")
	}
	return out
}

// ---------- K10 ----------

type apiKey struct{ api, kind string }

var removedAPIs = map[apiKey]string{
	{"extensions/v1beta1", ""}: "1.22", {"apps/v1beta1", ""}: "1.16", {"apps/v1beta2", ""}: "1.16",
	{"networking.k8s.io/v1beta1", ""}: "1.22", {"rbac.authorization.k8s.io/v1beta1", ""}: "1.22",
	{"admissionregistration.k8s.io/v1beta1", ""}: "1.22", {"apiextensions.k8s.io/v1beta1", ""}: "1.22",
	{"certificates.k8s.io/v1beta1", ""}: "1.22", {"coordination.k8s.io/v1beta1", ""}: "1.22",
	{"scheduling.k8s.io/v1beta1", ""}: "1.22", {"policy/v1beta1", ""}: "1.25",
	{"batch/v1beta1", ""}: "1.25", {"autoscaling/v2beta1", ""}: "1.25",
	{"discovery.k8s.io/v1beta1", ""}: "1.25", {"events.k8s.io/v1beta1", ""}: "1.25",
	{"node.k8s.io/v1beta1", ""}: "1.25", {"autoscaling/v2beta2", ""}: "1.26",
	{"flowcontrol.apiserver.k8s.io/v1beta1", ""}: "1.26", {"flowcontrol.apiserver.k8s.io/v1beta2", ""}: "1.29",
	{"flowcontrol.apiserver.k8s.io/v1beta3", ""}:     "1.32",
	{"storage.k8s.io/v1beta1", "CSIStorageCapacity"}: "1.27",
	{"storage.k8s.io/v1beta1", "CSIDriver"}:          "1.22", {"storage.k8s.io/v1beta1", "CSINode"}: "1.22",
	{"storage.k8s.io/v1beta1", "StorageClass"}: "1.22", {"storage.k8s.io/v1beta1", "VolumeAttachment"}: "1.22",
}

// EOL is upstream end of life per Kubernetes minor (kubernetes.io/releases); keep in step with rules_k.py.
var EOL = map[int]time.Time{
	32: time.Date(2026, 2, 28, 0, 0, 0, 0, time.UTC), 33: time.Date(2026, 6, 28, 0, 0, 0, 0, time.UTC),
	34: time.Date(2026, 10, 27, 0, 0, 0, 0, time.UTC), 35: time.Date(2027, 2, 28, 0, 0, 0, 0, time.UTC),
	36: time.Date(2027, 6, 28, 0, 0, 0, 0, time.UTC),
}

// Today is overridable for tests.
var Today = func() time.Time {
	y, m, d := time.Now().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

var controlPlane = map[string]bool{"kube-apiserver": true, "kube-controller-manager": true, "kube-scheduler": true,
	"kube-proxy": true}
var versionTag = regexp.MustCompile(`/(kube-[a-z-]+):v?1\.(\d+)(?:\.\d+)?`)

func removedAPI(d k8s.Doc, _ []k8s.Doc) []string {
	api, ok := d["apiVersion"].(string)
	if !ok {
		return nil
	}
	gone := removedAPIs[apiKey{api, d.Kind()}]
	if gone == "" {
		gone = removedAPIs[apiKey{api, ""}]
	}
	if gone == "" {
		return nil
	}
	return []string{fmt.Sprintf("%s uses %s, removed in Kubernetes %s: the next upgrade rejects it", d.Kind(), api, gone)}
}

// MinorSupported reports whether Kubernetes 1.<minor> still gets security fixes.
func MinorSupported(minor int) bool {
	lowest := 1 << 30
	for k := range EOL {
		if k < lowest {
			lowest = k
		}
	}
	if minor < lowest {
		return false
	}
	end, known := EOL[minor]
	return !known || !end.Before(Today())
}

func oldVersion(d k8s.Doc, _ []k8s.Doc) []string {
	spec := d.PodSpec()
	if spec == nil {
		return nil
	}
	var out []string
	for _, c := range k8s.Containers(spec) {
		image := ""
		if v, ok := c["image"]; ok {
			image = k8s.PyStr(v)
		}
		m := versionTag.FindStringSubmatch(image)
		if m == nil || !controlPlane[m[1]] {
			continue
		}
		minor, _ := strconv.Atoi(m[2])
		if !MinorSupported(minor) {
			out = append(out, fmt.Sprintf("%s is Kubernetes 1.%s, past end of life: no more security fixes", m[1], m[2]))
		}
	}
	return out
}

func deepEq(a, b any) bool { return reflect.DeepEqual(a, b) }

// KRules are SN016-SN034. SN019 (image CVEs) needs the Trivy scanner, not yet wired in Go: it reports nothing,
// exactly like the Python engine without `--cve`.
var KRules = []*Rule{
	{ID: "SN016", Title: "No seccomp profile", Severity: "medium", Check: seccomp, Fix: fixSeccomp,
		Solution: "Set securityContext.seccompProfile.type: RuntimeDefault on the pod (auto-fix)."},
	{ID: "SN017", Title: "hostPort binding", Severity: "medium", Check: hostPort,
		Solution: "Remove hostPort; expose the app through a Service instead."},
	{ID: "SN018", Title: "Unsafe kernel settings", Severity: "high", Check: kernel,
		Solution: "Drop procMount: Unmasked and unsafe sysctls; set node-level tuning on the node, not in pods."},
	{ID: "SN019", Title: "Image with known CVEs", Severity: "high", Check: func(k8s.Doc, []k8s.Doc) []string { return nil },
		Solution: "Rebuild on a patched base image or bump the package to the fixed version, then pin the new digest."},
	{ID: "SN020", Title: "RBAC escalation verbs", Severity: "high", Check: rbacEscalation,
		Solution: "Remove escalate/bind/impersonate, pod create/exec, nodes/proxy and token create from roles that don't " +
			"strictly need them; give those powers to named humans through a break-glass role."},
	{ID: "SN021", Title: "Binding to anonymous/all users", Severity: "critical", Check: anonymousBinding,
		Solution: "Bind the role to specific users, groups or service accounts, never system:unauthenticated, " +
			"system:anonymous or system:authenticated."},
	{ID: "SN022", Title: "No Pod Security Admission", Severity: "medium", Check: psaCheck, Fix: fixPSA,
		Solution: "Label the namespace pod-security.kubernetes.io/enforce=baseline (auto-fix, with warn/audit=restricted); " +
			"move to restricted once the warnings are clean."},
	{ID: "SN023", Title: "API audit logging off", Severity: "high", Check: auditFlags,
		Solution: "Start kube-apiserver with --audit-policy-file and --audit-log-path (or a webhook backend) and ship " +
			"the log off the node."},
	{ID: "SN024", Title: "Audit policy records nothing", Severity: "medium", Check: auditPolicy,
		Solution: "Log at least Metadata for everything and RequestResponse for secrets, RBAC and exec/attach."},
	{ID: "SN025", Title: "Weak API authentication", Severity: "critical", Check: apiserverAuth,
		Solution: "Set --anonymous-auth=false and remove --token-auth-file/--basic-auth-file; use OIDC or client " +
			"certificates."},
	{ID: "SN026", Title: "Long-lived credentials", Severity: "high", Check: longLivedCreds,
		Solution: "Delete legacy token Secrets and embedded kubeconfig secrets; use short-lived tokens " +
			"(TokenRequest, exec plugins, OIDC)."},
	{ID: "SN027", Title: "NetworkPolicy too open", Severity: "medium", Check: netpolOpen,
		Solution: "Name the allowed peers (podSelector/namespaceSelector) and add 169.254.169.254/32 to the except list " +
			"of any 0.0.0.0/0 egress."},
	{ID: "SN028", Title: "Secret committed to manifests", Severity: "high", Check: secretInGit,
		Solution: "Remove it from git, rotate the values, and deliver it with Sealed Secrets, SOPS or External Secrets."},
	{ID: "SN029", Title: "Secret in ConfigMap", Severity: "high", Check: secretInConfigMap,
		Solution: "Move the value into a Secret (or an external secret store) and rotate it."},
	{ID: "SN030", Title: "API server misconfigured", Severity: "high", Check: apiserverHardening,
		Solution: "Use --authorization-mode=Node,RBAC, --profiling=false, add NodeRestriction to " +
			"--enable-admission-plugins, remove --insecure-port, and set --encryption-provider-config."},
	{ID: "SN031", Title: "Kubelet misconfigured", Severity: "critical", Check: kubeletConfig,
		Solution: "In KubeletConfiguration set authentication.anonymous.enabled=false, webhook.enabled=true, " +
			"authorization.mode=Webhook and readOnlyPort=0."},
	{ID: "SN032", Title: "etcd unprotected", Severity: "critical", Check: etcdCheck,
		Solution: "Run etcd with --cert-file/--key-file, --client-cert-auth=true and --peer-client-cert-auth=true; " +
			"only the API server should reach it."},
	{ID: "SN033", Title: "Removed Kubernetes API", Severity: "high", Check: removedAPI,
		Solution: "Move the manifest to the current apiVersion (kubectl convert or pluto) before upgrading the cluster."},
	{ID: "SN034", Title: "Kubernetes past end of life", Severity: "high", Check: oldVersion,
		Solution: "Upgrade one minor version at a time to a supported release (the newest three minors)."},
}
