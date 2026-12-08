// Package license verifies Securenetes licences offline, exactly like engine/securenetes/license.py:
// token SN1.<base64url(payload JSON)>.<base64url(Ed25519 signature over "SN1.<payload part>")>.
// No valid licence = the Free plan, never a crash.
package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	prefix    = "SN1"
	clockSkew = 300
	maxToken  = 8192
)

// PublicKeys may sign licences: key id -> base64 raw Ed25519 public key. Keep in step with
// engine/securenetes/keys.py. Deliberately not read from the environment (anyone could add their own key).
var PublicKeys = map[string]string{
	// "sn-2026-12": "PASTE_PUBLIC_KEY_FROM_KEYGEN",
}

// FreeFeatures are what every user gets.
var FreeFeatures = []string{"scan", "viz", "json", "intel"}

// Entitlement is what this run may do.
type Entitlement struct {
	Plan      string
	Features  map[string]bool
	Tenant    string
	ExpiresAt int64
	Problem   string // why we fell back to Free, if we did
}

// Allows reports whether a feature is in the plan.
func (e Entitlement) Allows(f string) bool { return e.Features[f] }

// Free is the Free plan.
func Free(problem string) Entitlement {
	f := map[string]bool{}
	for _, x := range FreeFeatures {
		f[x] = true
	}
	return Entitlement{Plan: "free", Features: f, Problem: problem}
}

func b64d(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// Verify returns the payload of a valid token.
func Verify(token string, now time.Time, pubs map[string]string) (map[string]any, error) {
	token = strings.TrimSpace(token)
	if token == "" || len(token) > maxToken {
		return nil, errors.New("empty or oversized licence")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != prefix {
		return nil, errors.New("not a Securenetes licence")
	}
	raw, err1 := b64d(parts[1])
	sig, err2 := b64d(parts[2])
	var payload map[string]any
	if err1 != nil || err2 != nil || json.Unmarshal(raw, &payload) != nil {
		return nil, errors.New("licence is corrupted")
	}
	if v, _ := payload["v"].(float64); v != 1 {
		return nil, errors.New("unsupported licence version")
	}
	if pubs == nil {
		pubs = PublicKeys
	}
	pub, ok := pubs[fmt.Sprint(payload["kid"])]
	key, err := base64.StdEncoding.DecodeString(pub)
	if !ok || err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("licence signed by an unknown key")
	}
	if !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, errors.New("licence signature is invalid (edited or forged)")
	}
	ts := map[string]int64{}
	for _, k := range []string{"iat", "nbf", "exp"} {
		f, ok := payload[k].(float64)
		if !ok || f != float64(int64(f)) {
			return nil, fmt.Errorf("licence is missing %s", k)
		}
		ts[k] = int64(f)
	}
	if ts["nbf"] > now.Unix()+clockSkew {
		return nil, errors.New("licence is not valid yet (check the machine clock)")
	}
	if ts["exp"] <= now.Unix() {
		return nil, fmt.Errorf("licence expired on %s", time.Unix(ts["exp"], 0).UTC().Format("2006-01-02"))
	}
	if _, ok := payload["features"].([]any); !ok {
		return nil, errors.New("licence has no features")
	}
	if _, ok := payload["limits"].(map[string]any); !ok {
		return nil, errors.New("licence has no features")
	}
	return payload, nil
}

// FromPayload turns a verified payload into an entitlement.
func FromPayload(p map[string]any) Entitlement {
	f := map[string]bool{}
	for _, x := range p["features"].([]any) {
		if s, ok := x.(string); ok {
			f[s] = true
		}
	}
	exp, _ := p["exp"].(float64)
	return Entitlement{Plan: fmt.Sprint(p["plan"]), Features: f, Tenant: fmt.Sprint(p["tenant"]), ExpiresAt: int64(exp)}
}

func defaultPath() string {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "securenetes", "license")
}

// Load finds the licence (flag, $SECURENETES_LICENSE, $SECURENETES_LICENSE_FILE, ~/.config/securenetes/license).
func Load(flagValue string) Entitlement {
	token := ""
	switch {
	case strings.HasPrefix(strings.TrimSpace(flagValue), prefix+"."):
		token = flagValue
	case flagValue != "":
		b, err := os.ReadFile(flagValue)
		if err != nil {
			return Free("could not read the licence file")
		}
		token = string(b)
	case os.Getenv("SECURENETES_LICENSE") != "":
		token = os.Getenv("SECURENETES_LICENSE")
	default:
		path := os.Getenv("SECURENETES_LICENSE_FILE")
		if path == "" {
			path = defaultPath()
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return Free("")
		}
		token = string(b)
	}
	p, err := Verify(token, time.Now(), nil)
	if err != nil {
		return Free(err.Error())
	}
	return FromPayload(p)
}

// CheapestPlanWith names the cheapest plan that includes a feature (for upgrade messages).
func CheapestPlanWith(feature string) string {
	plans := []struct {
		name string
		f    []string
	}{
		{"Free", FreeFeatures},
		{"Startup", []string{"scan", "viz", "json", "intel", "switch", "fix", "lock", "chokepoints"}},
		{"Business", []string{"scan", "viz", "json", "intel", "switch", "fix", "lock", "chokepoints", "gate", "mirror"}},
	}
	for _, p := range plans {
		i := sort.SearchStrings(sorted(p.f), feature)
		if s := sorted(p.f); i < len(s) && s[i] == feature {
			return p.name
		}
	}
	return "Infra"
}

func sorted(l []string) []string {
	c := append([]string{}, l...)
	sort.Strings(c)
	return c
}
