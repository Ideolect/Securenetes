package rules

// SN035-SN042: tool-mapping gaps, databases and the capability rule found by the real mirror.
// Ported from rules_gap.py, rules_db.py and rules_psa.py.

import (
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/mzpworkspace/securenetes/go/internal/k8s"
)

// ---------- SN035 subdomain takeover ----------

var takeoverSuffixes = []string{".s3.amazonaws.com", ".s3-website", ".cloudfront.net", ".elasticbeanstalk.com",
	".herokuapp.com", ".herokudns.com", ".azurewebsites.net", ".cloudapp.net", ".trafficmanager.net",
	".blob.core.windows.net", ".github.io", ".netlify.app", ".vercel.app", ".pages.dev", ".firebaseapp.com",
	".web.app", ".storage.googleapis.com", ".myshopify.com", ".zendesk.com", ".fastly.net", ".ghost.io"}

func takeover(d k8s.Doc, all []k8s.Doc) []string {
	spec := k8s.Map(d["spec"])
	if d.Kind() == "Service" && spec["type"] == "ExternalName" {
		host := ""
		if v, ok := spec["externalName"]; ok {
			host = k8s.PyStr(v)
		}
		host = strings.TrimRight(strings.ToLower(host), ".")
		for _, s := range takeoverSuffixes {
			if strings.Contains(host, s) {
				return []string{fmt.Sprintf("ExternalName points at third-party host %s: if that resource is deleted, anyone can claim it", host)}
			}
		}
		return nil
	}
	if d.Kind() != "Ingress" {
		return nil
	}
	ns := d.Namespace()
	services := index(all).services[ns] // keyed by repr: names can be any YAML value
	if len(services) == 0 {
		return nil // this scan does not include the namespace's Services: can't judge
	}
	var out []string
	for _, r := range k8s.List(spec["rules"]) {
		rm := k8s.Map(r)
		for _, p := range k8s.List(k8s.Get(rm, "http", "paths")) {
			svc := k8s.Get(p, "backend", "service", "name")
			if k8s.Truthy(svc) && !services[k8s.PyRepr(svc)] {
				host := "*"
				if h, ok := rm["host"]; ok {
					host = k8s.PyStr(h)
				}
				out = append(out, fmt.Sprintf("host %s routes to missing Service '%s' (dangling route)", host, k8s.PyStr(svc)))
			}
		}
	}
	return out
}

// ---------- SN036 image signatures ----------

func hasSigningPolicy(all []k8s.Doc) bool {
	for _, o := range all {
		switch o.Kind() {
		case "ClusterImagePolicy", "ImagePolicy":
			return true
		case "ClusterPolicy", "Policy":
			for _, r := range k8s.List(k8s.Get(o["spec"], "rules")) {
				if k8s.Truthy(k8s.Map(r)["verifyImages"]) {
					return true // Kyverno verifyImages
				}
			}
		}
	}
	return false
}

func unsignedImages(d k8s.Doc, all []k8s.Doc) []string {
	spec := d.PodSpec()
	if spec == nil || memoSigning(all) {
		return nil
	}
	var out []string
	for _, c := range k8s.Containers(spec) {
		img := ""
		if v, ok := c["image"]; ok {
			img = k8s.PyStr(v)
		}
		if ImageTag(img) != "digest" {
			shown := "None"
			if v, ok := c["image"]; ok {
				shown = k8s.PyStr(v)
			}
			out = append(out, fmt.Sprintf("image '%s' is neither digest-pinned nor signature-verified", shown))
		}
	}
	return out
}

// scanIndex is built once per scan so rules that look at every object stay linear on big clusters.
type scanIndex struct {
	signing   bool
	nsNetpol  map[string]bool            // namespaces with any NetworkPolicy
	netpols   []k8s.Doc                  // NetworkPolicies that really restrict ingress
	dbs       []k8s.Doc                  // workloads that run a database
	services  map[string]map[string]bool // namespace -> Service names (repr)
	byNsLabel map[string][]k8s.Doc       // namespace -> database workloads
}

var idxMemo struct {
	mu    sync.Mutex
	first *k8s.Doc
	n     int
	idx   *scanIndex
}

func index(all []k8s.Doc) *scanIndex {
	if len(all) == 0 {
		return &scanIndex{}
	}
	idxMemo.mu.Lock()
	defer idxMemo.mu.Unlock()
	if idxMemo.first == &all[0] && idxMemo.n == len(all) {
		return idxMemo.idx
	}
	ix := &scanIndex{signing: hasSigningPolicy(all), nsNetpol: map[string]bool{},
		services: map[string]map[string]bool{}, byNsLabel: map[string][]k8s.Doc{}}
	for _, o := range all {
		switch o.Kind() {
		case "NetworkPolicy":
			ix.nsNetpol[o.Namespace()] = true
			if RestrictsIngress(o) {
				ix.netpols = append(ix.netpols, o)
			}
		case "Service":
			ns := o.Namespace()
			if ix.services[ns] == nil {
				ix.services[ns] = map[string]bool{}
			}
			ix.services[ns][k8s.PyRepr(k8s.Map(o["metadata"])["name"])] = true
		}
		if DBEngine(o) != "" {
			ix.dbs = append(ix.dbs, o)
			ix.byNsLabel[o.Namespace()] = append(ix.byNsLabel[o.Namespace()], o)
		}
	}
	idxMemo.first, idxMemo.n, idxMemo.idx = &all[0], len(all), ix
	return ix
}

func memoSigning(all []k8s.Doc) bool { return index(all).signing }

// ---------- SN038 open registry ----------

var registryImage = regexp.MustCompile(`(^|[/_-])(registry|distribution|zot|harbor-registry)([:@_-]|$)`)

func openRegistry(d k8s.Doc, _ []k8s.Doc) []string {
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
		image = image[strings.LastIndex(image, "/")+1:]
		port5000 := false
		for _, p := range k8s.List(c["ports"]) {
			if cp, ok := k8s.Map(p)["containerPort"].(int); ok && cp == 5000 {
				port5000 = true
			}
		}
		name := ""
		if v, ok := c["name"]; ok {
			name = k8s.PyStr(v)
		}
		if !(registryImage.MatchString(image) || (port5000 && strings.Contains(name, "registry"))) {
			continue
		}
		auth := false
		for _, e := range k8s.List(c["env"]) {
			if n, ok := k8s.Map(e)["name"].(string); ok && strings.HasPrefix(n, "REGISTRY_AUTH") {
				auth = true
			}
		}
		if !auth {
			out = append(out, fmt.Sprintf("container '%s' runs an image registry with no authentication "+
				"(anyone in the cluster can pull or push images)", cname(c)))
		}
	}
	return out
}

// ---------- databases ----------

type dbImage struct{ key, engine string }

var dbImages = []dbImage{ // order matters: first match wins, like the Python dict
	{"postgres", "PostgreSQL"}, {"postgis", "PostgreSQL"}, {"bitnami/postgresql", "PostgreSQL"},
	{"mysql", "MySQL"}, {"mariadb", "MariaDB"}, {"bitnami/mysql", "MySQL"}, {"percona", "MySQL"},
	{"mongo", "MongoDB"}, {"bitnami/mongodb", "MongoDB"},
	{"redis", "Redis"}, {"bitnami/redis", "Redis"}, {"valkey", "Redis"}, {"keydb", "Redis"},
	{"elasticsearch", "Elasticsearch"}, {"opensearch", "OpenSearch"}, {"couchdb", "CouchDB"},
	{"cassandra", "Cassandra"}, {"mcr.microsoft.com/mssql", "SQL Server"}, {"memcached", "Memcached"},
	{"neo4j", "Neo4j"}, {"clickhouse", "ClickHouse"}, {"influxdb", "InfluxDB"}, {"rabbitmq", "RabbitMQ"},
}

// DBPorts identify a database by the port it listens on.
var DBPorts = map[int]string{5432: "PostgreSQL", 3306: "MySQL", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch",
	5984: "CouchDB", 9042: "Cassandra", 1433: "SQL Server", 11211: "Memcached", 7687: "Neo4j",
	8123: "ClickHouse", 8086: "InfluxDB", 5672: "RabbitMQ"}

// DBEngine names the database a workload runs ("" if none).
func DBEngine(d k8s.Doc) string {
	spec := d.PodSpec()
	if spec == nil {
		return ""
	}
	for _, c := range k8s.Containers(spec) {
		image := ""
		if v, ok := c["image"]; ok {
			image = k8s.PyStr(v)
		}
		image, _, _ = strings.Cut(image, "@")
		if i := strings.LastIndex(image, ":"); i >= 0 {
			image = image[:i] // like Python's rsplit(":", 1)[0]
		}
		image = strings.ToLower(image)
		for _, di := range dbImages {
			k := di.key
			if image == k || strings.HasSuffix(image, "/"+k) || strings.HasPrefix(image, k+"/") || image == "library/"+k ||
				(strings.Contains(k, "/") && strings.HasSuffix(image, k)) {
				return di.engine
			}
		}
	}
	for _, c := range k8s.Containers(spec) {
		for _, p := range k8s.List(c["ports"]) {
			if cp, ok := k8s.Map(p)["containerPort"].(int); ok && DBPorts[cp] != "" {
				return DBPorts[cp]
			}
		}
	}
	return ""
}

func envOf(c map[string]any) map[string]string {
	out := map[string]string{}
	for _, e := range k8s.List(c["env"]) {
		em := k8s.Map(e)
		name := k8s.PyStr(em["name"])
		if k8s.Truthy(em["valueFrom"]) {
			out[name] = "<from secret>"
		} else if v, ok := em["value"]; ok {
			out[name] = k8s.PyStr(v)
		} else {
			out[name] = ""
		}
	}
	return out
}

func argvOf(c map[string]any) string {
	var parts []string
	for _, x := range append(append([]any{}, k8s.List(c["command"])...), k8s.List(c["args"])...) {
		parts = append(parts, k8s.PyStr(x))
	}
	return strings.Join(parts, " ")
}

func hasAny(env map[string]string, keys ...string) bool {
	for _, k := range keys {
		if _, ok := env[k]; ok {
			return true
		}
	}
	return false
}

func noAuth(engine string, c map[string]any) string {
	env, argv := envOf(c), argvOf(c)
	lower := func(k string) string { return strings.ToLower(env[k]) }
	switch engine {
	case "PostgreSQL":
		if lower("POSTGRES_HOST_AUTH_METHOD") == "trust" {
			return "POSTGRES_HOST_AUTH_METHOD=trust lets anyone log in without a password"
		}
		if !hasAny(env, "POSTGRES_PASSWORD", "POSTGRES_PASSWORD_FILE", "POSTGRESQL_PASSWORD") {
			return "no POSTGRES_PASSWORD: the server will not start safely or allows trust auth"
		}
	case "MySQL", "MariaDB":
		for _, k := range []string{"MYSQL_ALLOW_EMPTY_PASSWORD", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD", "ALLOW_EMPTY_PASSWORD"} {
			if v := lower(k); v == "yes" || v == "true" || v == "1" {
				return k + "=yes: root has an empty password"
			}
		}
	case "MongoDB":
		if !hasAny(env, "MONGO_INITDB_ROOT_PASSWORD", "MONGO_INITDB_ROOT_PASSWORD_FILE", "MONGODB_ROOT_PASSWORD") &&
			!strings.Contains(argv, "--auth") {
			return "MongoDB runs without --auth or a root password: open to every client"
		}
	case "Redis":
		if lower("ALLOW_EMPTY_PASSWORD") == "yes" {
			return "ALLOW_EMPTY_PASSWORD=yes: Redis accepts any client"
		}
		conf := false
		for _, m := range k8s.List(c["volumeMounts"]) {
			mp := ""
			if v, ok := k8s.Map(m)["mountPath"]; ok {
				mp = k8s.PyStr(v)
			}
			conf = conf || strings.Contains(mp, "redis.conf")
		}
		if !hasAny(env, "REDIS_PASSWORD", "REDIS_PASSWORD_FILE") && !strings.Contains(argv, "requirepass") &&
			!strings.Contains(argv, "--aclfile") && !conf {
			return "Redis has no requirepass/ACL: any pod (or anyone if exposed) can read and write all keys"
		}
	case "Elasticsearch", "OpenSearch":
		if lower("xpack.security.enabled") == "false" || lower("DISABLE_SECURITY_PLUGIN") == "true" ||
			lower("plugins.security.disabled") == "true" {
			return engine + " security is disabled: every index is readable and writable"
		}
	case "Memcached":
		return "Memcached has no authentication by design: never expose it beyond its own app"
	}
	return ""
}

func noAuthCheck(d k8s.Doc, _ []k8s.Doc) []string {
	engine := DBEngine(d)
	if engine == "" {
		return nil
	}
	var out []string
	for _, c := range k8s.Containers(d.PodSpec()) {
		if why := noAuth(engine, c); why != "" {
			out = append(out, fmt.Sprintf("%s container '%s': %s", engine, cname(c), why))
		}
	}
	return out
}

func labelsMatch(sel, labels map[string]any) bool {
	for k, v := range sel {
		lv, ok := labels[k]
		if !ok || !deepEq(lv, v) {
			if !(v == nil && !ok) {
				return false
			}
		}
	}
	return true
}

func selects(svc, w k8s.Doc) bool {
	sel := k8s.Map(k8s.Get(svc["spec"], "selector"))
	return len(sel) > 0 && svc.Namespace() == w.Namespace() && labelsMatch(sel, w.PodLabels())
}

func exposedDB(d k8s.Doc, all []k8s.Doc) []string {
	if d.Kind() != "Service" {
		return nil
	}
	spec := k8s.Map(d["spec"])
	stype := "ClusterIP"
	if v, ok := spec["type"]; ok {
		stype = k8s.PyStr(v)
	}
	if stype != "LoadBalancer" && stype != "NodePort" {
		return nil
	}
	var out []string
	for _, w := range index(all).byNsLabel[d.Namespace()] {
		if e := DBEngine(w); e != "" && selects(d, w) {
			out = append(out, fmt.Sprintf("%s exposes %s (%s) outside the cluster", stype, e, w.Ref()))
		}
	}
	if len(out) > 0 {
		return out
	}
	ports := k8s.List(spec["ports"])
	for _, p := range ports {
		if port, ok := k8s.Map(p)["port"].(int); ok && DBPorts[port] != "" {
			return []string{fmt.Sprintf("%s exposes the %s port %s outside the cluster", stype, DBPorts[port],
				k8s.PyStr(k8s.Map(ports[0])["port"]))}
		}
	}
	return nil
}

func netpolSelects(np, w k8s.Doc) bool {
	sel := k8s.Map(k8s.Get(np["spec"], "podSelector", "matchLabels"))
	return np.Namespace() == w.Namespace() && labelsMatch(sel, w.PodLabels())
}

// RestrictsIngress is true when a NetworkPolicy really limits who connects.
func RestrictsIngress(np k8s.Doc) bool {
	spec := k8s.Map(np["spec"])
	types := k8s.List(spec["policyTypes"])
	if !k8s.Truthy(spec["policyTypes"]) {
		types = nil
		if _, has := spec["ingress"]; has || !k8s.Truthy(spec["egress"]) {
			types = []any{"Ingress"}
		}
	}
	if !contains(types, "Ingress") {
		return false
	}
	for _, r := range k8s.List(spec["ingress"]) {
		if peersAny(k8s.Map(r)["from"]) {
			return false
		}
	}
	return true
}

// Guarded reports whether a restricting NetworkPolicy selects the workload.
func Guarded(w k8s.Doc, all []k8s.Doc) bool {
	for _, o := range index(all).netpols {
		if netpolSelects(o, w) {
			return true
		}
	}
	return false
}

func dbNoNetpol(d k8s.Doc, all []k8s.Doc) []string {
	engine := DBEngine(d)
	if engine == "" || Guarded(d, all) {
		return nil
	}
	return []string{engine + " accepts connections from every pod in the cluster (no NetworkPolicy restricts it)"}
}

// ---------- SN042 ----------

func capsNotDropped(d k8s.Doc, _ []k8s.Doc) []string {
	spec := d.PodSpec()
	if spec == nil {
		return nil
	}
	var out []string
	for _, c := range k8s.Containers(spec) {
		dropped := false
		for _, x := range k8s.List(k8s.Get(sc(c), "capabilities", "drop")) {
			dropped = dropped || strings.ToUpper(k8s.PyStr(x)) == "ALL"
		}
		if !dropped {
			out = append(out, fmt.Sprintf("container '%s' keeps the default Linux capabilities", k8s.PyStr(orNone(c, "name"))))
		}
	}
	return out
}

func dropAll(c map[string]any) {
	s := ensureSC(c)
	caps := k8s.Map(s["capabilities"])
	if caps == nil {
		caps = map[string]any{}
		s["capabilities"] = caps
	}
	caps["drop"] = []any{"ALL"}
}

// MoreRules are SN035-SN042. SN037 (secret in an image layer) needs the Trivy scanner, not yet wired in Go:
// it reports nothing, exactly like the Python engine without `--cve`.
var MoreRules = []*Rule{
	{ID: "SN035", Title: "Subdomain takeover risk", Severity: "high", Check: takeover, Scope: "cluster",
		Solution: "Delete the DNS record / ExternalName or the dangling Ingress rule before deleting the cloud resource; " +
			"keep DNS and workloads in the same change."},
	{ID: "SN036", Title: "No image signature verification", Severity: "medium", Check: unsignedImages, Scope: "cluster",
		Solution: "Pin images by @sha256 digest and enforce signatures (cosign + Kyverno verifyImages or sigstore " +
			"policy-controller)."},
	{ID: "SN037", Title: "Secret baked into image", Severity: "critical", Check: func(k8s.Doc, []k8s.Doc) []string { return nil },
		Solution: "Rotate the leaked value now, remove it from the Dockerfile/build context (.dockerignore, build secrets), " +
			"rebuild and delete the old image tags."},
	{ID: "SN038", Title: "Unauthenticated image registry", Severity: "high", Check: openRegistry,
		Solution: "Enable registry auth (REGISTRY_AUTH htpasswd/token) with TLS, and allow only the CI identity to push."},
	{ID: "SN039", Title: "Database exposed outside the cluster", Severity: "critical", Check: exposedDB, Scope: "cluster",
		Solution: "Make the database Service ClusterIP; reach it from outside only through a bastion, VPN or the app's API."},
	{ID: "SN040", Title: "Database without authentication", Severity: "critical", Check: noAuthCheck,
		Solution: "Set a strong password from a Secret (POSTGRES_PASSWORD, MYSQL_ROOT_PASSWORD, MONGO_INITDB_ROOT_PASSWORD, " +
			"REDIS_PASSWORD / requirepass, xpack security on) and rotate any client that used no password."},
	{ID: "SN041", Title: "Database open to every pod", Severity: "high", Check: dbNoNetpol, Scope: "cluster",
		Solution: "Add a NetworkPolicy that allows the database port only from the app pods that need it."},
	{ID: "SN042", Title: "Linux capabilities not dropped", Severity: "medium", Check: capsNotDropped, Fix: fixContainers(dropAll),
		Solution: "Add securityContext.capabilities.drop: [\"ALL\"] and add back only a capability the app proves it needs " +
			"(usually NET_BIND_SERVICE)."},
}
