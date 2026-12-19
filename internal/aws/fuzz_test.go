package aws

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The AWS snapshot reader: untrusted JSON in a file. Load must refuse anything that is not a valid snapshot of
// this kind, and whatever it accepts must pass Validate.
func FuzzAWSSnapshotLoad(f *testing.F) {
	f.Add([]byte(`{"kind":"securenetes.aws/v1"}`))
	f.Add([]byte(`{"kind":"other"}`))
	f.Add([]byte("junk"))
	f.Fuzz(func(t *testing.T, data []byte) {
		p := filepath.Join(t.TempDir(), "snap.snaws.json")
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Load(p)
		if err != nil {
			return
		}
		if s.Kind != Kind {
			t.Fatalf("loaded snapshot kind %q, want %q", s.Kind, Kind)
		}
		if err := Validate(s); err != nil {
			t.Fatalf("loaded snapshot fails Validate: %v", err)
		}
	})
}

func TestLoadRejectsOversizeSnapshot(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big.snaws.json")
	if err := os.WriteFile(p, make([]byte, maxSnapshotBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversize snapshot: err = %v, want a too-large refusal", err)
	}
}
