package k8s

import (
	"reflect"
	"sort"
	"sync"
)

// YAML maps keep their file order in Python (dicts are ordered); Go maps do not. The loader records each
// mapping's key order here so rules that walk a mapping (e.g. ConfigMap data) report in the same order.
var keyOrder sync.Map // map pointer -> []string

func setKeys(m map[string]any, keys []string) { keyOrder.Store(reflect.ValueOf(m).Pointer(), keys) }

// Keys returns m's keys in YAML file order (sorted for maps built in Go).
func Keys(m map[string]any) []string {
	if m == nil {
		return nil
	}
	var keys []string
	seen := map[string]bool{}
	if v, ok := keyOrder.Load(reflect.ValueOf(m).Pointer()); ok {
		for _, k := range v.([]string) { // file order first ...
			if _, still := m[k]; still && !seen[k] {
				keys, seen[k] = append(keys, k), true
			}
		}
	}
	var added []string // ... then keys a fix added, sorted
	for k := range m {
		if !seen[k] {
			added = append(added, k)
		}
	}
	sort.Strings(added)
	return append(keys, added...)
}
