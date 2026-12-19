// Package prove duplicates the company's databases and internet-facing apps as real containers on an
// isolated Docker network, attacks them, applies the heal, attacks again, and checks the app still works.
//
// A heal is PROVEN only when, in the mirror: attack before heal = WORKED (the hole is real), attack after
// heal = BLOCKED, and health after heal = PASS. Containers are labelled and removed; passwords are fresh
// canaries; the real company is never touched here.
package prove

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

// Images used by the mirror (pinned).
const (
	WAFImage  = "owasp/modsecurity-crs:4-nginx-alpine-202411071011"
	CurlImage = "curlimages/curl:8.11.1"
	label     = "securenetes.io/mirror=1"
)

// Attacks the OWASP Core Rule Set must stop, in order.
var Attacks = [][2]string{
	{"sql-injection", "/?id=1%27%20OR%20%271%27=%271"},
	{"xss", "/?q=%3Cscript%3Ealert(1)%3C/script%3E"},
	{"command-injection", "/?cmd=;cat%20/etc/passwd"},
	{"path-traversal", "/?file=../../../../etc/passwd"},
}

// Proof of one heal.
type Proof struct {
	Target       string   `json:"target"`
	Hole         string   `json:"hole"`
	Heal         string   `json:"heal"`
	AttackBefore string   `json:"attack_before"` // WORKED | BLOCKED
	AttackAfter  string   `json:"attack_after"`
	HealthAfter  string   `json:"health_after"` // PASS | FAIL
	Evidence     []string `json:"evidence"`
	CanaryIDs    []string `json:"canary_ids,omitempty"` // ids of the hunt/confirm/after-heal canaries, never values
	Proven       bool     `json:"proven"`
}

func (p *Proof) seal() *Proof {
	p.Proven = p.AttackBefore == "WORKED" && p.AttackAfter == "BLOCKED" && p.HealthAfter == "PASS"
	return p
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // never fall back to predictable canaries, passwords or network names
	}
	return hex.EncodeToString(b)
}

// Mirror runs containers on one private network.
type Mirror struct {
	docker  []string
	Net     string
	started []string
	timeout time.Duration
	hunter  bool // host mirrors get the hunter image (full tool set) for the LLM agent
}

// New finds docker (or `$SN_DOCKER`, e.g. "sudo docker").
func New(docker string) (*Mirror, error) {
	if docker == "" {
		docker = os.Getenv("SN_DOCKER")
	}
	if docker == "" {
		docker = "docker"
	}
	parts := strings.Fields(docker)
	bin := parts[0]
	if bin == "sudo" && len(parts) > 1 {
		bin = parts[len(parts)-1]
	}
	if _, err := exec.LookPath(bin); err != nil {
		return nil, errors.New("docker not found on PATH")
	}
	return &Mirror{docker: parts, Net: "sn-mirror-" + randHex(4), timeout: 120 * time.Second}, nil
}

func (m *Mirror) run(timeout time.Duration, args ...string) (int, string) {
	if timeout == 0 {
		timeout = m.timeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.docker[0], append(m.docker[1:], args...)...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), strings.TrimSpace(out.String())
		}
		return 1, strings.TrimSpace(out.String() + err.Error())
	}
	return 0, strings.TrimSpace(out.String())
}

// Available reports whether the docker daemon answers.
func (m *Mirror) Available() bool { c, _ := m.run(20*time.Second, "info"); return c == 0 }

// Open creates the isolated network (no internet).
func (m *Mirror) Open() error {
	if c, out := m.run(0, "network", "create", "--internal", "--label", label, m.Net); c != 0 {
		return fmt.Errorf("could not create the mirror network: %s", out)
	}
	return nil
}

// Close removes every container and the network.
func (m *Mirror) Close() {
	m.Reset()
	m.run(0, "network", "rm", m.Net)
}

// Reset removes the last scenario's containers.
func (m *Mirror) Reset() {
	for _, c := range m.started {
		m.run(0, "rm", "-f", c)
	}
	m.started = nil
}

// EnsureImage pulls an image if it is not local.
func (m *Mirror) EnsureImage(image string) bool {
	if c, _ := m.run(0, "image", "inspect", image); c == 0 {
		return true
	}
	c, _ := m.run(10*time.Minute, "pull", "-q", image)
	return c == 0
}

func (m *Mirror) start(name, image string, env map[string]string, cmd ...string) (string, error) {
	return m.startWith(name, image, nil, env, cmd...)
}

// startWith runs a container on the mirror network with extra `docker run` flags (e.g. --hostname).
func (m *Mirror) startWith(name, image string, extra []string, env map[string]string, cmd ...string) (string, error) {
	full := m.Net + "-" + name
	args := []string{"run", "-d", "--name", full, "--network", m.Net, "--network-alias", name, "--label", label}
	args = append(args, extra...)
	for k, v := range env {
		args = append(args, "-e", k+"="+v)
	}
	args = append(append(args, image), cmd...)
	if c, out := m.run(0, args...); c != 0 {
		return "", fmt.Errorf("could not start %s: %s", image, out)
	}
	m.started = append(m.started, full)
	return full, nil
}

func (m *Mirror) stop(full string) {
	m.run(0, "rm", "-f", full)
	for i, c := range m.started {
		if c == full {
			m.started = append(m.started[:i], m.started[i+1:]...)
			break
		}
	}
}

func (m *Mirror) probe(image string, env map[string]string, cmd ...string) string {
	args := []string{"run", "--rm", "--network", m.Net, "--label", label}
	for k, v := range env {
		args = append(args, "-e", k+"="+v)
	}
	_, out := m.run(0, append(append(args, image), cmd...)...)
	return out
}

func wait(check func() bool, tries int) bool {
	for i := 0; i < tries; i++ {
		if check() {
			return true
		}
		time.Sleep(time.Second)
	}
	return false
}

// ---------- databases ----------

func envOf(d k8s.Doc) map[string]string {
	out := map[string]string{}
	cs := k8s.Containers(d.PodSpec())
	if len(cs) == 0 {
		return out
	}
	for _, e := range k8s.List(cs[0]["env"]) {
		em := k8s.Map(e)
		v, has := em["value"]
		if !has {
			continue
		}
		name := k8s.PyStr(em["name"])
		if rules.SecretName.MatchString(name) || strings.Contains(strings.ToUpper(name), "KEY") {
			out[name] = "canary-" + randHex(6)
		} else {
			out[name] = k8s.PyStr(v)
		}
	}
	return out
}

func imageOf(d k8s.Doc) string {
	cs := k8s.Containers(d.PodSpec())
	if len(cs) == 0 {
		return ""
	}
	return k8s.Str(cs[0]["image"])
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func verdict(worked bool) string {
	if worked {
		return "WORKED"
	}
	return "BLOCKED"
}

func proveRedis(m *Mirror, d k8s.Doc) (*Proof, error) {
	image, pw := imageOf(d), "canary-"+randHex(8)
	attack := []string{"redis-cli", "-h", "db", "CONFIG", "GET", "dir"}
	worked := func(out string) bool { return strings.Contains(out, "dir") && !strings.Contains(out, "NOAUTH") }
	c, err := m.start("db", image, envOf(d))
	if err != nil {
		return nil, err
	}
	wait(func() bool { return strings.Contains(m.probe(image, nil, "redis-cli", "-h", "db", "PING"), "PONG") }, 30)
	before := m.probe(image, nil, attack...)
	m.stop(c)
	if _, err := m.start("db", image, nil, "redis-server", "--requirepass", pw); err != nil {
		return nil, err
	}
	wait(func() bool { return strings.Contains(m.probe(image, nil, "redis-cli", "-h", "db", "PING"), "NOAUTH") }, 30)
	after := m.probe(image, nil, attack...)
	health := m.probe(image, nil, "redis-cli", "-h", "db", "-a", pw, "--no-auth-warning", "PING")
	hp := "FAIL"
	if strings.Contains(health, "PONG") {
		hp = "PASS"
	}
	return (&Proof{Target: d.Ref(), Hole: "SN040 Redis without a password", Heal: "requirepass from a Secret",
		AttackBefore: verdict(worked(before)), AttackAfter: verdict(worked(after)), HealthAfter: hp,
		Evidence: []string{"before: " + cut(before, 120), "after: " + cut(after, 120), "health: " + cut(health, 60)}}).seal(), nil
}

func provePostgres(m *Mirror, d k8s.Doc) (*Proof, error) {
	image, pw := imageOf(d), "canary-"+randHex(8)
	q := []string{"psql", "-h", "db", "-U", "postgres", "-tAc", "select 'in-as-' || current_user"}
	env := envOf(d)
	if _, ok := env["POSTGRES_PASSWORD"]; !ok {
		if _, ok := env["POSTGRES_HOST_AUTH_METHOD"]; !ok {
			env["POSTGRES_HOST_AUTH_METHOD"] = "trust"
		}
	}
	ready := func() bool { return strings.Contains(m.probe(image, nil, "pg_isready", "-h", "db"), "accepting") }
	c, err := m.start("db", image, env)
	if err != nil {
		return nil, err
	}
	wait(ready, 60)
	before := m.probe(image, nil, q...)
	m.stop(c)
	if _, err := m.start("db", image, map[string]string{"POSTGRES_PASSWORD": pw}); err != nil {
		return nil, err
	}
	wait(ready, 60)
	time.Sleep(2 * time.Second) // first boot restarts the server once after init
	wait(ready, 60)
	after := m.probe(image, map[string]string{"PGCONNECT_TIMEOUT": "5"}, q...)
	health := m.probe(image, map[string]string{"PGPASSWORD": pw}, q...)
	hp := "FAIL"
	if strings.Contains(health, "in-as-postgres") {
		hp = "PASS"
	}
	return (&Proof{Target: d.Ref(), Hole: "SN040 PostgreSQL trust login", Heal: "POSTGRES_PASSWORD from a Secret, no trust auth",
		AttackBefore: verdict(strings.Contains(before, "in-as-postgres")), AttackAfter: verdict(strings.Contains(after, "in-as-postgres")),
		HealthAfter: hp, Evidence: []string{"before: " + cut(before, 120), "after: " + cut(after, 120), "health: " + cut(health, 60)}}).seal(), nil
}

var dbScenarios = map[string]func(*Mirror, k8s.Doc) (*Proof, error){"Redis": proveRedis, "PostgreSQL": provePostgres}

// ---------- internet-facing app behind the WAF ----------

func proveWAF(m *Mirror, d k8s.Doc) ([]*Proof, error) {
	image := imageOf(d)
	if !m.EnsureImage(image) {
		image = "nginx:1.27-alpine" // stand-in when the company image cannot be pulled here
	}
	if _, err := m.start("app", image, nil); err != nil {
		return nil, err
	}
	if _, err := m.start("waf", WAFImage, map[string]string{"BACKEND": "http://app:80", "BLOCKING_PARANOIA": "1",
		"MODSEC_RULE_ENGINE": "On"}); err != nil {
		return nil, err
	}
	code := func(host, path string) string {
		return m.probe(CurlImage, nil, "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5", "http://"+host+path)
	}
	wait(func() bool { return code("waf:8080", "/") == "200" }, 60)
	health := "FAIL"
	if code("waf:8080", "/") == "200" {
		health = "PASS"
	}
	var out []*Proof
	for _, a := range Attacks {
		before, after := code("app", a[1]), code("waf:8080", a[1])
		ab := "WORKED"
		if before == "403" || before == "000" || before == "" {
			ab = "BLOCKED"
		}
		aa := "WORKED"
		if after == "403" {
			aa = "BLOCKED"
		}
		out = append(out, (&Proof{Target: d.Ref(), Hole: "T1190 " + a[0], Heal: "OWASP CRS WAF in front of the service",
			AttackBefore: ab, AttackAfter: aa, HealthAfter: health,
			Evidence: []string{"direct: HTTP " + before, "via WAF: HTTP " + after, "image: " + image}}).seal())
	}
	return out, nil
}

// Run proves every database without auth and the first internet-exposed web workload.
func Run(docs []k8s.Doc, m *Mirror, waf bool) ([]*Proof, error) {
	found := rules.Scan(docs, nil)
	openAuth, exposed := map[string]bool{}, map[string]bool{}
	for _, f := range found {
		if f.RuleID == "SN040" {
			openAuth[f.Resource] = true
		}
		if f.RuleID == "SN014" {
			exposed[f.Resource] = true
		}
	}
	var proofs []*Proof
	for _, d := range docs {
		if !openAuth[d.Ref()] {
			continue
		}
		fn := dbScenarios[rules.DBEngine(d)]
		if fn == nil || !m.EnsureImage(imageOf(d)) {
			continue
		}
		p, err := fn(m, d)
		m.Reset()
		if err != nil {
			return proofs, err
		}
		proofs = append(proofs, p)
	}
	if !waf {
		return proofs, nil
	}
	var target k8s.Doc
	for _, d := range docs {
		if d.PodSpec() == nil || rules.DBEngine(d) != "" {
			continue
		}
		for r := range exposed {
			if strings.Contains(d.Ref(), r) || strings.Contains(r, d.Ref()) {
				target = d
			}
		}
		if target != nil {
			break
		}
	}
	if target == nil {
		for _, d := range docs {
			if d.PodSpec() != nil && strings.Contains(imageOf(d), "nginx") {
				target = d
				break
			}
		}
	}
	if target != nil {
		ps, err := proveWAF(m, target)
		m.Reset()
		if err != nil {
			return proofs, err
		}
		proofs = append(proofs, ps...)
	}
	return proofs, nil
}

// Command is the docker command the mirror runs (for tools that start their own containers on its network).
func (m *Mirror) Command() []string { return append([]string(nil), m.docker...) }

// StartApp runs a company image on the mirror's internal network under alias and waits until it answers HTTP on
// port. The app has no published port and no route out: only containers on the mirror network reach it.
func (m *Mirror) StartApp(alias, image string, port int) (string, error) {
	if !m.EnsureImage(image) {
		return "", fmt.Errorf("could not pull %s", image)
	}
	if !m.EnsureImage(CurlImage) {
		return "", fmt.Errorf("could not pull %s", CurlImage)
	}
	if _, err := m.start(alias, image, nil); err != nil {
		return "", err
	}
	u := fmt.Sprintf("http://%s:%d", alias, port)
	up := wait(func() bool {
		c := m.probe(CurlImage, nil, "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "3", u+"/")
		return c != "" && c != "000"
	}, 90)
	if !up {
		return "", fmt.Errorf("%s did not answer HTTP on port %d in the mirror", image, port)
	}
	return u, nil
}

// Plant writes a canary file into a running app's container (docker cp, so the image needs no shell). The file is
// world-readable, so an app that runs as any user can be made to show it; only the mirror's copy ever has it.
func (m *Mirror) Plant(alias, path, value string) error {
	f, err := os.CreateTemp("", "sn-canary-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(value + "\n"); err != nil {
		f.Close()
		return err
	}
	f.Close()
	if err := os.Chmod(f.Name(), 0o644); err != nil {
		return err
	}
	if c, out := m.run(0, "cp", f.Name(), m.Net+"-"+alias+":"+path); c != 0 {
		return fmt.Errorf("could not plant the canary in %s: %s", alias, out)
	}
	return nil
}
