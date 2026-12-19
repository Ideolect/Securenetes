package billing

import (
	"strconv"
	"testing"
)

// The SSE Last-Event-ID parser: a decimal uint64 or rejection. Anything accepted must round-trip to the same id.
func FuzzLastEventID(f *testing.F) {
	f.Add("12345")
	f.Add("12x")
	f.Add("")
	f.Fuzz(func(t *testing.T, v string) {
		n, ok := parseLastEventID(v)
		if v == "" && ok {
			t.Fatal("empty Last-Event-ID accepted")
		}
		if !ok {
			return
		}
		m, ok := parseLastEventID(strconv.FormatUint(n, 10))
		if !ok || m != n {
			t.Fatalf("accepted id %q (%d) does not round-trip", v, n)
		}
	})
}
