// Package k8s loads Kubernetes manifests into plain maps and gives safe accessors.
// Behaviour matches the retired Python loader (PyYAML semantics), proven on 3,719 real-world findings.
package k8s

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Doc is one Kubernetes object.
type Doc map[string]any

// WorkloadKinds have a pod template.
var WorkloadKinds = map[string]bool{"Pod": true, "Deployment": true, "StatefulSet": true, "DaemonSet": true,
	"ReplicaSet": true, "Job": true, "CronJob": true}

var clusterScoped = map[string]bool{"ClusterRole": true, "ClusterRoleBinding": true, "Namespace": true, "Node": true}

// Map returns v as a map, or nil.
func Map(v any) map[string]any {
	switch m := v.(type) {
	case map[string]any:
		return m
	case Doc:
		return m
	}
	return nil
}

// List returns v as a list, or nil.
func List(v any) []any {
	l, _ := v.([]any)
	return l
}

// Str returns v as a string ("" if absent or not a string).
func Str(v any) string {
	s, _ := v.(string)
	return s
}

// Get walks nested maps: Get(doc, "spec", "template", "spec").
func Get(v any, keys ...string) any {
	for _, k := range keys {
		m := Map(v)
		if m == nil {
			return nil
		}
		v = m[k]
	}
	return v
}

// IsTrue is Python's `x is True`.
func IsTrue(v any) bool { b, ok := v.(bool); return ok && b }

// IsFalse is Python's `x is False`.
func IsFalse(v any) bool { b, ok := v.(bool); return ok && !b }

// Truthy is Python truthiness for YAML values.
func Truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case int:
		return x != 0
	case float64:
		return x != 0
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	}
	return true
}

// Kind of the object.
func (d Doc) Kind() string { return Str(d["kind"]) }

// Namespace of the object ("default" when unset).
func (d Doc) Namespace() string {
	if ns, ok := Map(d["metadata"])["namespace"]; ok {
		return PyStr(ns)
	}
	return "default"
}

// Name of the object ("?" when unset).
func (d Doc) Name() string {
	if n, ok := Map(d["metadata"])["name"]; ok {
		return PyStr(n)
	}
	return "?"
}

// Ref is the stable id `Kind/namespace/name` (cluster-scoped kinds use `_cluster`).
func (d Doc) Ref() string {
	ns := d.Namespace()
	if clusterScoped[d.Kind()] {
		ns = "_cluster"
	}
	return fmt.Sprintf("%s/%s/%s", d.Kind(), ns, d.Name())
}

// Source file the object came from.
func (d Doc) Source() string { return Str(d["_source"]) }

// PodSpec returns the (mutable) pod spec of a workload, or nil.
func (d Doc) PodSpec() map[string]any {
	kind := d.Kind()
	if !WorkloadKinds[kind] {
		return nil
	}
	spec := Map(d["spec"])
	if kind == "Pod" {
		if spec == nil {
			return map[string]any{} // Python returns {} (not None) for a Pod without spec
		}
		return spec
	}
	if kind == "CronJob" {
		spec = Map(Get(spec, "jobTemplate", "spec"))
	}
	ps := Map(Get(spec, "template", "spec"))
	if len(ps) == 0 {
		return nil
	}
	return ps
}

// PodLabels of a workload's pod template.
func (d Doc) PodLabels() map[string]any {
	if d.Kind() == "Pod" {
		return Map(Get(d["metadata"], "labels"))
	}
	spec := Map(d["spec"])
	if d.Kind() == "CronJob" {
		spec = Map(Get(spec, "jobTemplate", "spec"))
	}
	return Map(Get(spec, "template", "metadata", "labels"))
}

// Containers returns containers then initContainers.
func Containers(spec map[string]any) []map[string]any {
	var out []map[string]any
	for _, key := range []string{"containers", "initContainers"} {
		for _, c := range List(spec[key]) {
			if m := Map(c); m != nil {
				out = append(out, m)
			}
		}
	}
	return out
}

// ---------- loading ----------

func isYAML(p string) bool {
	ext := filepath.Ext(p)
	return ext == ".yaml" || ext == ".yml"
}

// StateDir is Securenetes' own folder in a repo: the guard's check script and its output.
const StateDir = ".securenetes"

// YAMLFiles lists .yaml/.yml files under the given paths (folders recursively, sorted like Python's sorted(rglob)).
// Securenetes keeps its own output (healed copies, runtime defences, the gate) in StateDir: never read as the
// company's infrastructure, unless that folder itself is the path given.
func YAMLFiles(paths []string) []string {
	var files []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		if !st.IsDir() {
			files = append(files, p)
			continue
		}
		var found []string
		_ = filepath.WalkDir(p, func(path string, de fs.DirEntry, err error) error {
			if err == nil && de.IsDir() && path != p && de.Name() == StateDir {
				return filepath.SkipDir
			}
			if err == nil && !de.IsDir() && isYAML(path) {
				found = append(found, path)
			}
			return nil
		})
		sort.Slice(found, func(i, j int) bool { return lessParts(found[i], found[j]) })
		files = append(files, found...)
	}
	return files
}

// lessParts orders paths part by part, like Python's PurePath comparison.
func lessParts(a, b string) bool {
	pa, pb := strings.Split(a, string(filepath.Separator)), strings.Split(b, string(filepath.Separator))
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return len(pa) < len(pb)
}

// Load returns every Kubernetes object in the paths. `*List` kinds are flattened; a broken file is
// reported on stderr and skipped so it cannot hide holes in the rest.
// ChartRenderer renders a Helm chart to YAML. nil = use `helm template` when helm is on PATH.
var ChartRenderer func(chart string) ([]byte, error)

func helmTemplate(chart string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "helm", "template", "securenetes-scan", chart) // argv, no shell, no cluster
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return nil, fmt.Errorf("%s", msg)
	}
	return out, nil
}

// chartDirs finds Helm charts (folders holding Chart.yaml), sorted like the Python engine.
func chartDirs(paths []string) []string {
	var charts []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		if !st.IsDir() {
			if filepath.Base(p) == "Chart.yaml" {
				charts = append(charts, filepath.Dir(p))
			}
			continue
		}
		var found []string
		_ = filepath.WalkDir(p, func(path string, de fs.DirEntry, err error) error {
			if err == nil && de.IsDir() && path != p && de.Name() == StateDir {
				return filepath.SkipDir
			}
			if err == nil && !de.IsDir() && de.Name() == "Chart.yaml" {
				found = append(found, filepath.Dir(path))
			}
			return nil
		})
		sort.Slice(found, func(i, j int) bool { return lessParts(found[i], found[j]) })
		charts = append(charts, found...)
	}
	return charts
}

func renderCharts(charts []string, warn io.Writer) ([]Doc, []string) {
	render := ChartRenderer
	if render == nil {
		if _, err := exec.LookPath("helm"); err == nil {
			render = helmTemplate
		}
	}
	if render == nil {
		if len(charts) > 0 {
			var names []string
			for i, c := range charts {
				if i == 3 {
					break
				}
				names = append(names, filepath.Base(c))
			}
			fmt.Fprintf(warn, "securenetes: SOLUTION: install helm to scan %d Helm chart(s) (%s); their templates were skipped.\n",
				len(charts), strings.Join(names, ", "))
		}
		return nil, nil
	}
	var docs []Doc
	var done []string
	for _, chart := range charts {
		out, err := render(chart)
		if err != nil {
			fmt.Fprintf(warn, "securenetes: could not render chart %s: %v\n", chart, err)
			continue
		}
		objs, err := decodeAll(out)
		if err != nil {
			fmt.Fprintf(warn, "securenetes: could not render chart %s: %v\n", chart, err)
			continue
		}
		abs, _ := filepath.Abs(chart)
		if r, err := filepath.EvalSymlinks(abs); err == nil {
			abs = r
		}
		done = append(done, abs)
		for _, o := range objs {
			if m := Map(o); m != nil && Str(m["kind"]) != "" {
				m["_source"] = chart + "/(helm template)"
				docs = append(docs, Doc(m))
			}
		}
	}
	return docs, done
}

func insideAny(file string, dirs []string) bool {
	if len(dirs) == 0 {
		return false
	}
	abs, _ := filepath.Abs(file)
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		abs = r
	}
	for _, d := range dirs {
		if strings.HasPrefix(abs, d+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func Load(paths []string, warn io.Writer) []Doc {
	helmDocs, rendered := renderCharts(chartDirs(paths), warn)
	var files []string
	for _, f := range YAMLFiles(paths) {
		if !insideAny(f, rendered) { // already scanned as rendered output
			files = append(files, f)
		}
	}
	parsed := make([][]any, len(files))
	failed := make([]bool, len(files))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < runtime.NumCPU(); w++ { // parse files in parallel, keep their order
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				raw, err := os.ReadFile(files[i])
				if err != nil {
					continue
				}
				objs, err := decodeAll(raw)
				parsed[i], failed[i] = objs, err != nil
			}
		}()
	}
	for i := range files {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	docs := helmDocs
	for i, f := range files {
		if failed[i] {
			fmt.Fprintf(warn, "securenetes: skipped %s: not valid YAML\n", f)
			continue
		}
		for _, o := range parsed[i] {
			m := Map(o)
			if m == nil || Str(m["kind"]) == "" {
				continue
			}
			items := []any{m}
			if strings.HasSuffix(Str(m["kind"]), "List") {
				items = List(m["items"])
			}
			for _, it := range items {
				im := Map(it)
				if im == nil || Str(im["kind"]) == "" {
					continue
				}
				im["_source"] = f
				docs = append(docs, Doc(im))
			}
		}
	}
	return docs
}

func decodeAll(raw []byte) ([]any, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var out []any
	for {
		var n yaml.Node
		err := dec.Decode(&n)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		v, err := fromNode(&n)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
}

// fromNode converts a YAML node like PyYAML's safe_load: a repeated key keeps its last value (as PyYAML and
// many real manifests do), and "<<" merge keys copy the merged map's keys that are not set explicitly.
func fromNode(n *yaml.Node) (any, error) {
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return nil, nil
		}
		return fromNode(n.Content[0])
	case yaml.AliasNode:
		return fromNode(n.Alias)
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			v, err := fromNode(c)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.MappingNode:
		out := map[string]any{}
		var order []string
		var merged []map[string]any
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, vn := n.Content[i], n.Content[i+1]
			v, err := fromNode(vn)
			if err != nil {
				return nil, err
			}
			if k.Tag == "!!merge" || (k.Value == "<<" && k.Style == 0 && k.Tag != "!!str") {
				switch mv := v.(type) {
				case map[string]any:
					merged = append(merged, mv)
				case []any:
					for _, x := range mv {
						if m := Map(x); m != nil {
							merged = append(merged, m)
						}
					}
				}
				continue
			}
			if kk := k; kk.Kind == yaml.AliasNode && kk.Alias != nil {
				k = kk.Alias
			}
			if k.Kind == yaml.MappingNode || k.Kind == yaml.SequenceNode {
				return nil, fmt.Errorf("line %d: unhashable key", k.Line) // PyYAML refuses these (e.g. {{template}})
			}
			key, err := fromNode(k)
			if err != nil {
				return nil, err
			}
			ks := PyStr(key)
			if _, seen := out[ks]; !seen {
				order = append(order, ks)
			}
			out[ks] = v // last one wins, like PyYAML
		}
		var mergedOrder []string
		for _, m := range merged { // explicit keys and earlier merges win; PyYAML puts merged keys first
			for _, k := range Keys(m) {
				if _, ok := out[k]; !ok {
					out[k] = m[k]
					mergedOrder = append(mergedOrder, k)
				}
			}
		}
		setKeys(out, append(mergedOrder, order...))
		return out, nil
	}
	if n.Kind == yaml.ScalarNode && n.Style == 0 && n.Tag == "!!str" {
		if b, ok := yaml11Bool[n.Value]; ok { // PyYAML (and old manifests) read `privileged: yes` as true
			return b, nil
		}
	}
	var v any
	if err := n.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

var yaml11Bool = map[string]bool{"yes": true, "Yes": true, "YES": true, "on": true, "On": true, "ON": true,
	"no": false, "No": false, "NO": false, "off": false, "Off": false, "OFF": false}
