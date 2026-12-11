package scanners

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/mzpworkspace/securenetes/internal/rules"
)

// advisoryRe finds the advisory a scanner's lead id is about: a CVE or a GitHub advisory (GHSA). Scanners write it
// their own way, some with the package after it ("CVE-2024-1234-django"), so only the advisory itself is kept.
var advisoryRe = regexp.MustCompile(`(?i)\b(CVE-[0-9]{4}-[0-9]{4,7}|GHSA(?:-[0-9a-z]{4}){3})\b`)

// lineRe is a ":line" at the end of a file place (dependency scanners name different lines of the same manifest).
var lineRe = regexp.MustCompile(`:[0-9]+$`)

// correlate folds the findings that are one bug seen by different scanners into one finding, so the report shows
// each bug once with every scanner that saw it:
//
//   - the same hole the mirror proved (the same proof), whichever scanners reported it;
//   - the same advisory (CVE or GHSA id) at the same place (the file, any line, or the same address in the mirror).
//
// The finding kept is the most severe, the first in run order on a tie; its Detail names every scanner that saw the
// bug, and the count says how many agree. Two findings from one scanner are never folded together: one scanner
// naming one advisory twice in one file is two places to fix. Anything without a proof or an advisory id is left as
// it is. Order is kept, so a parallel check still reads the same as a serial one.
func correlate(in []rules.Finding) []rules.Finding {
	type cluster struct {
		at      int      // index in out of the finding kept
		sources []string // scanners that saw it, in run order
	}
	var out []rules.Finding
	var clusters []*cluster
	byKey := map[string][]*cluster{}
	rank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	sev := func(s string) int {
		if r, ok := rank[s]; ok {
			return r
		}
		return len(rank)
	}
	for _, f := range in {
		k := bugKey(f)
		if k == "" {
			out = append(out, f)
			continue
		}
		var into *cluster
		for _, c := range byKey[k] {
			seen := false
			for _, s := range c.sources {
				seen = seen || s == f.Source
			}
			if !seen {
				into = c
				break
			}
		}
		if into == nil {
			c := &cluster{at: len(out), sources: []string{f.Source}}
			byKey[k] = append(byKey[k], c)
			clusters = append(clusters, c)
			out = append(out, f)
			continue
		}
		into.sources = append(into.sources, f.Source)
		if sev(f.Severity) < sev(out[into.at].Severity) {
			out[into.at] = f
		}
	}
	for _, c := range clusters {
		if len(c.sources) > 1 {
			out[c.at].Detail = agreed(out[c.at].Detail, c.sources)
		}
	}
	return out
}

// bugKey is what makes two findings one bug, or "" when nothing does.
func bugKey(f rules.Finding) string {
	if ev, ok := strings.CutPrefix(f.Detail, ProvenPrefix); ok {
		ev, _, _ = strings.Cut(ev, " (reported by ")
		return "proven\x00" + ev
	}
	id := f.Title
	if _, rest, ok := strings.Cut(f.Title, ": "); ok {
		id = rest
	}
	id, _, _ = strings.Cut(id, " ") // the scanner's own id comes first; its name follows
	adv := advisoryRe.FindString(id)
	if adv == "" {
		return ""
	}
	where, _, _ := strings.Cut(f.Resource, " (+")
	if !strings.Contains(where, "(mirror)") {
		where = lineRe.ReplaceAllString(where, "")
	}
	return "advisory\x00" + strings.ToUpper(adv) + "\x00" + where
}

// agreed rewrites a kept finding's Detail to name every scanner that saw the bug.
func agreed(detail string, sources []string) string {
	by := strings.Join(sources, ", ")
	if ev, ok := strings.CutPrefix(detail, ProvenPrefix); ok {
		ev, _, _ = strings.Cut(ev, " (reported by ")
		return clean(ProvenPrefix+ev+" (reported by "+by+")", 580)
	}
	return clean("reported by "+by+" ("+strconv.Itoa(len(sources))+" scanners agree); a lead until the mirror proves it", 580)
}
