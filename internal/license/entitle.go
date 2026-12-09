package license

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/internal/plans"
)

// ErrNotEntitled is returned when the plan does not include something (exit code 4).
type ErrNotEntitled struct{ Msg string }

func (e ErrNotEntitled) Error() string { return e.Msg }

// FreeLimits are the Free plan's limits (0 = unlimited).
var FreeLimits = map[string]int{"max_resources": 100, "max_clusters": 1, "max_repos": 1, "ask_per_day": 3}

// Paid reports whether a licence is in use.
func (e Entitlement) Paid() bool { return e.Plan != "free" }

// StillValid: a paid licence stays valid until it expires.
func (e Entitlement) StillValid(now time.Time) bool { return !e.Paid() || now.Unix() < e.ExpiresAt }

// Require explains (solution first) how to get a feature the plan lacks.
func (e Entitlement) Require(feature string) error {
	if e.Allows(feature) {
		return nil
	}
	plan := CheapestPlanWith(feature)
	why := ""
	if e.Problem != "" {
		why = " (" + e.Problem + ")"
	}
	return ErrNotEntitled{fmt.Sprintf("SOLUTION: buy %s or higher at %s, then run `securenetes license pull` and "+
		"`securenetes guard on PATH`.\n    problem:  '%s' is not in your %s plan%s.", plan, plans.PayURL(), feature, e.Plan, why)}
}

// CheckLimit refuses work over a plan limit.
func (e Entitlement) CheckLimit(name string, used int) error {
	if c := e.Limits[name]; c > 0 && used > c {
		return ErrNotEntitled{fmt.Sprintf("SOLUTION: split the scan into smaller folders, or get a bigger plan at %s.\n"+
			"    problem:  %d %s is over the %s limit of %d.", plans.PayURL(), used, strings.TrimPrefix(name, "max_"), e.Plan, c)}
	}
	return nil
}

// FeatureList returns the features, sorted.
func (e Entitlement) FeatureList() []string {
	var l []string
	for f := range e.Features {
		l = append(l, f)
	}
	sort.Strings(l)
	return l
}

// SaveToken verifies a token, then stores it (0600) where Load finds it.
func SaveToken(token, path string) (string, error) {
	if _, err := Verify(token, time.Now(), nil); err != nil {
		return "", err
	}
	if path == "" {
		path = defaultPath()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(strings.TrimSpace(token)+"\n"), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// AskQuota counts Free answers per day on this machine.
func (e Entitlement) AskQuota() error {
	c := e.Limits["ask_per_day"]
	if c == 0 {
		return nil
	}
	f := filepath.Join(filepath.Dir(defaultPath()), "ask-count")
	today := time.Now().Format("2006-01-02")
	used := 0
	if raw, err := os.ReadFile(f); err == nil {
		var day string
		var n int
		if _, err := fmt.Sscanf(string(raw), "%s %d", &day, &n); err == nil && day == today {
			used = n
		}
	}
	if used >= c {
		return ErrNotEntitled{fmt.Sprintf("SOLUTION: get unlimited answers with a plan at %s, or ask again tomorrow.\n"+
			"    problem:  the %s plan includes %d answers a day.", plans.PayURL(), e.Plan, c)}
	}
	_ = os.MkdirAll(filepath.Dir(f), 0o700)
	return os.WriteFile(f, []byte(fmt.Sprintf("%s %d\n", today, used+1)), 0o600)
}
