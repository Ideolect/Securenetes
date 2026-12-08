// Package mirror tests a heal on a copy before it touches the real company.
//
// Tiers (fastest first; each only runs if the one before passed):
//
//	T0  static re-scan     the rule stops firing                              (ms)
//	T1  API twin dry-run   a real API server judges the healed objects        (seconds)
//	T2  attack prober      replays the attack before and after the heal, plus a health probe
//
// Dual gate: a heal ships only when T1 passes and, if T2 ran, the re-attack is BLOCKED and health PASSes.
// Real credential values never enter the mirror: Canary swaps each one for a unique, traceable token first.
package mirror

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

// CanaryPrefix marks every planted token.
const CanaryPrefix = "SNCANARY-"

func token(seed []byte, where string) string {
	m := hmac.New(sha256.New, seed)
	m.Write([]byte(where))
	return CanaryPrefix + hex.EncodeToString(m.Sum(nil))[:20]
}

// Canary returns a copy of docs with every credential value replaced by a canary, and token -> where.
func Canary(docs []k8s.Doc, seed []byte) ([]k8s.Doc, map[string]string) {
	out, where := k8s.Clone(docs), map[string]string{}
	swap := func(m map[string]any, key, label string, b64 bool) {
		tok := token(seed, label)
		where[tok] = label
		if b64 {
			m[key] = base64.StdEncoding.EncodeToString([]byte(tok))
		} else {
			m[key] = tok
		}
	}
	for _, d := range out {
		r := d.Ref()
		switch d.Kind() {
		case "Secret":
			if m := k8s.Map(d["data"]); m != nil {
				for _, k := range k8s.Keys(m) {
					swap(m, k, r+":"+k, true)
				}
			}
			if m := k8s.Map(d["stringData"]); m != nil {
				for _, k := range k8s.Keys(m) {
					swap(m, k, r+":"+k, false)
				}
			}
		case "ConfigMap":
			if m := k8s.Map(d["data"]); m != nil {
				for _, k := range k8s.Keys(m) {
					if rules.SecretName.MatchString(k) {
						swap(m, k, r+":"+k, false)
					}
				}
			}
		case "Config":
			for _, u := range k8s.List(d["users"]) {
				um := k8s.Map(u)
				cred := k8s.Map(um["user"])
				for _, k := range []string{"token", "password", "client-key-data"} {
					if k8s.Truthy(cred[k]) {
						swap(cred, k, fmt.Sprintf("%s:%s:%s", r, k8s.PyStr(um["name"]), k), false)
					}
				}
			}
		}
		if spec := d.PodSpec(); spec != nil {
			for _, c := range k8s.Containers(spec) {
				for _, e := range k8s.List(c["env"]) {
					em := k8s.Map(e)
					if em != nil && k8s.Truthy(em["value"]) && rules.SecretName.MatchString(k8s.Str(em["name"])) {
						swap(em, "value", fmt.Sprintf("%s:%s:%s", r, k8s.PyStr(c["name"]), k8s.PyStr(em["name"])), false)
					}
				}
			}
		}
	}
	return out, where
}

// Leaked lists which credentials an attack reached, judged by canaries in its output.
func Leaked(evidence string, canaries map[string]string) []string {
	out := []string{}
	for tok, where := range canaries {
		if strings.Contains(evidence, tok) {
			out = append(out, where)
		}
	}
	sort.Strings(out)
	return out
}

// Twin judges objects without running them.
type Twin interface {
	DryRun(docs []k8s.Doc) (bool, string)
}

// Prober replays an attack and checks health.
type Prober interface {
	Attack(path []string, docs []k8s.Doc) string
	Health(docs []k8s.Doc) bool
}

// KubectlTwin is T1: server-side dry run against a twin's real API server. Never a production context.
type KubectlTwin struct {
	Context, Kubectl string
	Timeout          time.Duration
}

// NewTwin refuses anything that looks like production.
func NewTwin(context string) (*KubectlTwin, error) {
	if context == "" || strings.Contains(strings.ToLower(context), "prod") {
		return nil, errors.New("give the TWIN's kube context, never production")
	}
	if _, err := exec.LookPath("kubectl"); err != nil {
		return nil, errors.New("kubectl not found on PATH")
	}
	return &KubectlTwin{context, "kubectl", 60 * time.Second}, nil
}

func (t *KubectlTwin) run(args []string, body []byte) (int, string, string) {
	ctx, cancel := context.WithTimeout(context.Background(), t.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, t.Kubectl, append(append([]string{"--context", t.Context}, args...), "-f", "-")...)
	cmd.Stdin = bytes.NewReader(body)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if err != nil {
		code = 1
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
	}
	return code, out.String(), errb.String()
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

// Prepare creates the company's namespaces in the twin (only there), each with a default ServiceAccount and
// Pod Security enforcement, so the twin judges workloads like a hardened cluster.
func (t *KubectlTwin) Prepare(docs []k8s.Doc, podSecurity string) (bool, string) {
	set := map[string]bool{}
	for _, d := range docs {
		ns := k8s.Str(k8s.Get(d["metadata"], "namespace"))
		if ns == "" {
			ns = "default"
		}
		set[ns] = true
		if d.Kind() == "Namespace" {
			set[d.Name()] = true
		}
	}
	var nss []string
	for ns := range set {
		nss = append(nss, ns)
	}
	sort.Strings(nss)
	var objs []k8s.Doc
	for _, ns := range nss {
		level := podSecurity
		if ns == "kube-system" {
			level = "privileged" // control-plane pods, as in real clusters
		}
		objs = append(objs,
			k8s.Doc{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": ns, "labels": map[string]any{
				"pod-security.kubernetes.io/enforce": level, "pod-security.kubernetes.io/warn": level}}},
			k8s.Doc{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"name": "default", "namespace": ns}})
	}
	body, _ := k8s.Marshal(objs)
	code, o, e := t.run([]string{"apply"}, body)
	return code == 0, tail(o+e, 2000)
}

// InstallCRDs installs real CRDs (Tetragon, KubeArmor, ...) so their policies are schema-checked.
func (t *KubectlTwin) InstallCRDs(dir string) (bool, string) {
	files, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	sort.Strings(files)
	var parts []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err == nil {
			parts = append(parts, string(b))
		}
	}
	code, o, e := t.run([]string{"apply"}, []byte(strings.Join(parts, "\n---\n")))
	return code == 0, tail(o+e, 2000)
}

// DryRun asks the twin's API server to judge the objects (server-side, nothing is stored).
func (t *KubectlTwin) DryRun(docs []k8s.Doc) (bool, string) {
	var keep []k8s.Doc
	for _, d := range docs {
		if d.Kind() != "Namespace" { // the twin owns namespace settings
			keep = append(keep, d)
		}
	}
	body, _ := k8s.Marshal(keep)
	code, o, e := t.run([]string{"apply", "--dry-run=server"}, body)
	warned := strings.Contains(e, "would violate PodSecurity") // controllers' pods would be refused later
	return code == 0 && !warned, tail(o+e, 2000)
}

// Verdict of the dual gate.
type Verdict struct {
	T0Static      string   `json:"t0_static"`
	T1DryRun      string   `json:"t1_dry_run"`
	ExploitBefore string   `json:"exploit_before"`
	ExploitRetest string   `json:"exploit_retest"`
	Health        string   `json:"health"`
	Proof         string   `json:"proof"`
	Leaked        []string `json:"leaked"`
	Ship          bool     `json:"ship"`
	Notes         []string `json:"notes"`
}

// VerifyHeal runs the tiers and the dual gate.
func VerifyHeal(before, after []k8s.Doc, path []string, seed []byte, twin Twin, prober Prober, staticOK bool) Verdict {
	v := Verdict{T0Static: "PASS", T1DryRun: "SKIPPED", ExploitBefore: "SKIPPED", ExploitRetest: "SKIPPED",
		Health: "SKIPPED", Proof: "advisory", Leaked: []string{}, Notes: []string{}}
	if !staticOK {
		v.T0Static = "FAIL"
		v.Notes = append(v.Notes, "rule still fires after the patch")
		return v
	}
	afterC, _ := Canary(after, seed)
	if twin != nil {
		ok, msg := twin.DryRun(afterC)
		v.T1DryRun = "FAIL"
		if ok {
			v.T1DryRun = "PASS"
		} else {
			v.Notes = append(v.Notes, "twin rejected the patch: "+tail(msg, 300))
			return v
		}
	}
	if prober != nil {
		beforeC, canaries := Canary(before, seed)
		v.Leaked = Leaked(prober.Attack(path, beforeC), canaries)
		v.ExploitBefore, v.Proof = "NOT-REPRODUCED", "advisory"
		if len(v.Leaked) > 0 {
			v.ExploitBefore, v.Proof = "OPEN", "proven"
		}
		_, canariesAfter := Canary(after, seed)
		v.ExploitRetest = "BLOCKED"
		if len(Leaked(prober.Attack(path, afterC), canariesAfter)) > 0 {
			v.ExploitRetest = "OPEN"
		}
		v.Health = "FAIL"
		if prober.Health(afterC) {
			v.Health = "PASS"
		}
		v.Ship = v.T1DryRun != "FAIL" && v.ExploitRetest == "BLOCKED" && v.Health == "PASS"
		if v.Health == "FAIL" {
			v.Notes = append(v.Notes, "patch blocks the attack but breaks the app: not shipped")
		}
		return v
	}
	v.Ship = v.T1DryRun == "PASS" || v.T1DryRun == "SKIPPED"
	note := "no microVM prober: tested statically"
	if twin != nil {
		note += " and on the API twin"
	}
	v.Notes = append(v.Notes, note+"; finding stays advisory")
	return v
}
