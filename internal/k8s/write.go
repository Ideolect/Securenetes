package k8s

import (
	"bytes"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// toNode builds a YAML node that keeps each mapping's file order (new keys go last).
func toNode(v any) *yaml.Node {
	switch x := v.(type) {
	case Doc:
		return toNode(map[string]any(x))
	case map[string]any:
		n := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for _, k := range Keys(x) {
			if k == "_source" {
				continue
			}
			n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k}, toNode(x[k]))
		}
		return n
	case []any:
		n := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, e := range x {
			n.Content = append(n.Content, toNode(e))
		}
		return n
	}
	var n yaml.Node
	_ = n.Encode(v)
	return &n
}

// Marshal writes documents as a multi-document YAML stream.
func Marshal(docs []Doc) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	for _, d := range docs {
		if err := enc.Encode(toNode(d)); err != nil {
			return nil, err
		}
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// WriteBySource writes docs grouped by the file they came from into dir (keeping the base names).
// With dir == "" they replace their source files in place.
func WriteBySource(docs []Doc, dir string) ([]string, error) {
	var order []string
	group := map[string][]Doc{}
	for _, d := range docs {
		src := d.Source()
		if _, ok := group[src]; !ok {
			order = append(order, src)
		}
		group[src] = append(group[src], d)
	}
	var written []string
	for _, src := range order {
		out := src
		if dir != "" {
			out = filepath.Join(dir, filepath.Base(src))
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return written, err
			}
		}
		raw, err := Marshal(group[src])
		if err != nil {
			return written, err
		}
		if err := os.WriteFile(out, raw, 0o644); err != nil {
			return written, err
		}
		written = append(written, out)
	}
	return written, nil
}

// Clone deep-copies docs so a heal never touches the originals.
func Clone(docs []Doc) []Doc {
	out := make([]Doc, len(docs))
	for i, d := range docs {
		out[i] = Doc(clone(map[string]any(d)).(map[string]any))
	}
	return out
}

func clone(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = clone(e)
		}
		setKeys(m, Keys(x))
		return m
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			l[i] = clone(e)
		}
		return l
	}
	return v
}

// CloneValue deep-copies any YAML value (keeping mapping order).
func CloneValue(v any) any { return clone(v) }

// DecodeAll parses a YAML stream like PyYAML's safe_load_all (repeated keys, merges, YAML 1.1 booleans).
func DecodeAll(raw []byte) ([]any, error) { return decodeAll(raw) }

// SetKeys records the key order of a mapping built in Go.
func SetKeys(m map[string]any, keys []string) { setKeys(m, keys) }

// MarshalValue writes one YAML document keeping mapping order.
func MarshalValue(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(toNode(v)); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
