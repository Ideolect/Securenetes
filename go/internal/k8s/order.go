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
	if v, ok := keyOrder.Load(reflect.ValueOf(m).Pointer()); ok {
		keys := v.([]string)
		if len(keys) == len(m) {
			return keys
		}
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
