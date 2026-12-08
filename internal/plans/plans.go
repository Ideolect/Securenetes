// Package plans holds the tenant plans: what each kind of company gets after it pays. The billing server
// copies a plan's features and limits into the signed licence, so a custom deal is a licence change, not a code
// change. Prices live only here, on the server side: a checkout never trusts an amount sent by the browser.
// Prices are in paise (INR x 100).
package plans

import (
	"fmt"
	"strings"
)

// Features is every gated capability of the CLI. Free shows every hole; paid closes them and keeps them closed.
var Features = []string{"scan", "viz", "json", "intel", "switch", "fix", "lock", "chokepoints", "gate", "mirror"}

// Cycles: days of access one payment buys.
var Cycles = map[string]int{"monthly": 30, "yearly": 365}

// Plan is one plan.
type Plan struct {
	ID         string           `json:"id"`
	Name       string           `json:"name"`
	TenantType string           `json:"for"`
	Features   []string         `json:"features"`
	Limits     map[string]int   `json:"limits"` // 0 = unlimited
	Prices     map[string]int64 `json:"prices"` // cycle -> paise; empty = not sold online
	Currency   string           `json:"currency"`
}

// Price of one cycle.
func (p Plan) Price(cycle string) (int64, error) {
	v, ok := p.Prices[cycle]
	if !ok {
		return 0, fmt.Errorf("plan '%s' has no '%s' price", p.ID, cycle)
	}
	return v, nil
}

// Has reports whether the plan includes a feature.
func (p Plan) Has(f string) bool {
	for _, x := range p.Features {
		if x == f {
			return true
		}
	}
	return false
}

// Order is the display order.
var Order = []string{"free", "startup", "business", "infra"}

// Plans by id.
var Plans = map[string]Plan{
	"free": {"free", "Free", "anyone trying it", []string{"scan", "viz", "json", "intel"},
		map[string]int{"max_resources": 100, "max_clusters": 1, "max_repos": 1, "ask_per_day": 3}, map[string]int64{}, "INR"},
	"startup": {"startup", "Startup", "small business",
		[]string{"scan", "viz", "json", "intel", "switch", "fix", "lock", "chokepoints"},
		map[string]int{"max_resources": 500, "max_clusters": 1},
		map[string]int64{"monthly": 2_099_00, "yearly": 20_990_00}, "INR"},
	"business": {"business", "Business", "growing company with production clusters",
		[]string{"scan", "viz", "json", "intel", "switch", "fix", "lock", "chokepoints", "gate", "mirror"},
		map[string]int{"max_resources": 5_000, "max_clusters": 5},
		map[string]int64{"monthly": 10_999_00, "yearly": 1_09_990_00}, "INR"},
	"infra": {"infra", "Infra", "infrastructure / platform business", Features,
		map[string]int{"max_resources": 0, "max_clusters": 0},
		map[string]int64{"monthly": 25_999_00, "yearly": 2_59_990_00}, "INR"},
}

// Get a plan by id.
func Get(id string) (Plan, error) {
	p, ok := Plans[id]
	if !ok {
		return Plan{}, fmt.Errorf("unknown plan '%s'; choose one of %s", id, strings.Join(Order, ", "))
	}
	return p, nil
}

// CheapestWith is the cheapest plan sold online that includes a feature ("" if none).
func CheapestWith(feature string) string {
	best, price := "", int64(-1)
	for _, id := range Order {
		p := Plans[id]
		m, ok := p.Prices["monthly"]
		if ok && p.Has(feature) && (price < 0 || m < price) {
			best, price = p.Name, m
		}
	}
	return best
}
