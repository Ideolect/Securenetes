// Package coverage is the scoreboard: which rules answer which OWASP Kubernetes Top 10 risk.
// Tests fail if a risk has no rule or a rule is not mapped, so coverage can only go up.
package coverage

import "github.com/mzpworkspace/securenetes/internal/rules"

// Risk ids in order, and their titles.
var Risks = []string{"K01", "K02", "K03", "K04", "K05", "K06", "K07", "K08", "K09", "K10"}

var Titles = map[string]string{
	"K01": "Insecure Workload Configurations", "K02": "Supply Chain Vulnerabilities",
	"K03": "Overly Permissive RBAC Configurations", "K04": "Lack of Centralized Policy Enforcement",
	"K05": "Inadequate Logging and Monitoring", "K06": "Broken Authentication Mechanisms",
	"K07": "Missing Network Segmentation Controls", "K08": "Secrets Management Failures",
	"K09": "Misconfigured Cluster Components", "K10": "Outdated and Vulnerable Kubernetes Components",
}

// RuleRisks: rule -> risks it covers (first one is the main one).
var RuleRisks = map[string][]string{
	"SN001": {"K01"}, "SN002": {"K01"}, "SN003": {"K01"}, "SN004": {"K01"}, "SN005": {"K01"},
	"SN006": {"K02"}, "SN007": {"K01"}, "SN008": {"K01"}, "SN009": {"K01"}, "SN010": {"K08"},
	"SN011": {"K03", "K08"}, "SN012": {"K03"}, "SN013": {"K03"}, "SN014": {"K07"}, "SN015": {"K07"},
	"SN016": {"K01"}, "SN017": {"K01", "K07"}, "SN018": {"K01"}, "SN019": {"K02", "K10"},
	"SN020": {"K03"}, "SN021": {"K03", "K06"}, "SN022": {"K04"}, "SN023": {"K05"}, "SN024": {"K05"},
	"SN025": {"K06"}, "SN026": {"K06", "K08"}, "SN027": {"K07"}, "SN028": {"K08"}, "SN029": {"K08"},
	"SN030": {"K09", "K06", "K08"}, "SN031": {"K09", "K06"}, "SN032": {"K09", "K08"},
	"SN033": {"K10"}, "SN034": {"K10"},
	"SN035": {"K07"}, "SN036": {"K02"}, "SN037": {"K02", "K08"}, "SN038": {"K02", "K06"},
	"SN039": {"K07"}, "SN040": {"K06"}, "SN041": {"K07"}, "SN042": {"K01"},
}

// EngineFeatures answer a risk beyond the rule list.
var EngineFeatures = map[string]string{
	"K04": "admission gate (`securenetes gate`) blocks risky objects cluster-wide",
	"K05": "switch + regression lock report every change that adds a hole",
}

// Row is one risk.
type Row struct {
	Risk    string   `json:"risk"`
	Title   string   `json:"title"`
	Rules   []string `json:"rules"`
	AutoFix []string `json:"auto_fix"`
	Engine  string   `json:"engine"`
}

func in(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Report builds the OWASP Kubernetes Top 10 scoreboard.
func Report() []Row {
	var rows []Row
	for _, k := range Risks {
		r := Row{Risk: k, Title: Titles[k], Rules: []string{}, AutoFix: []string{}, Engine: EngineFeatures[k]}
		for _, rule := range rules.All {
			if in(RuleRisks[rule.ID], k) {
				r.Rules = append(r.Rules, rule.ID)
				if rule.Fix != nil {
					r.AutoFix = append(r.AutoFix, rule.ID)
				}
			}
		}
		rows = append(rows, r)
	}
	return rows
}

// Unmapped lists rules with no risk.
func Unmapped() []string {
	var out []string
	for _, r := range rules.All {
		if _, ok := RuleRisks[r.ID]; !ok {
			out = append(out, r.ID)
		}
	}
	return out
}
