// Package knowledge is everything the engine knows, in one fast, inspectable index (SQLite FTS5): every
// answer traces to a rule, an ATT&CK technique, a tool or a finding in your infra. Big tool lists are indexed
// by what they mean (name, tactic, techniques, description), not by loading their code.
package knowledge

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	_ "modernc.org/sqlite" // pure Go, FTS5 built in

	"github.com/mzpworkspace/securenetes/internal/coverage"
	"github.com/mzpworkspace/securenetes/internal/intel"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

// DefaultDB is where the index lives.
const DefaultDB = ".securenetes-knowledge.db"

const schema = `
CREATE TABLE IF NOT EXISTS item (
    kind TEXT NOT NULL, key TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, data TEXT NOT NULL,
    PRIMARY KEY (kind, key)
);
CREATE VIRTUAL TABLE IF NOT EXISTS item_fts USING fts5(kind UNINDEXED, key UNINDEXED, title, body,
    tokenize = 'porter unicode61');`

var word = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9._-]*`)

// Synonyms map Hinglish / everyday words to the words the index uses.
var Synonyms = map[string]string{
	"miner": "cryptomining hijacking", "mining": "cryptomining", "chori": "steal credentials",
	"password": "credentials secret", "leak": "exfiltration secret", "rokein": "", "kaise": "", "rokna": "",
	"escape": "escape host node", "admin": "cluster-admin", "token": "token serviceaccount",
	"internet": "exposed public", "ddos": "denial", "dos": "denial",
}

// KB is an open index.
type KB struct{ db *sql.DB }

// Open opens (or creates) the index.
func Open(path string) (*KB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &KB{db}, nil
}

// Close closes the index.
func (k *KB) Close() error { return k.db.Close() }

func (k *KB) put(tx *sql.Tx, kind, key, title, body string, data any) error {
	raw, _ := json.Marshal(data)
	for _, q := range []string{"DELETE FROM item WHERE kind=? AND key=?", "DELETE FROM item_fts WHERE kind=? AND key=?"} {
		if _, err := tx.Exec(q, kind, key); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("INSERT INTO item VALUES (?,?,?,?,?)", kind, key, title, body, string(raw)); err != nil {
		return err
	}
	_, err := tx.Exec("INSERT INTO item_fts VALUES (?,?,?,?)", kind, key, title, body)
	return err
}

func (k *KB) tx(fn func(*sql.Tx) error) error {
	tx, err := k.db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// BuildCore indexes every rule, technique and tool.
func (k *KB) BuildCore() (int, error) {
	n := 0
	err := k.tx(func(tx *sql.Tx) error {
		for _, r := range rules.All {
			risks := coverage.RuleRisks[r.ID]
			var titles []string
			for _, x := range risks {
				titles = append(titles, coverage.Titles[x])
			}
			if err := k.put(tx, "rule", r.ID, r.ID+" "+r.Title,
				fmt.Sprintf("%s. %s Severity %s. OWASP %s %s", r.Title, r.Solution, r.Severity, strings.Join(risks, " "), strings.Join(titles, " ")),
				map[string]any{"severity": r.Severity, "auto_fix": r.Fix != nil, "solution": r.Solution, "risks": risks}); err != nil {
				return err
			}
			n++
		}
		for _, t := range intel.Techniques {
			if err := k.put(tx, "technique", t.ID, t.ID+" "+t.Name,
				fmt.Sprintf("%s. %s Detect: %s. %s", t.Tactic, t.Approach, t.Detect, t.Gap),
				map[string]any{"tactic": t.Tactic, "rules": t.BlockedBy, "gap": t.Gap, "detect": t.Detect}); err != nil {
				return err
			}
			n++
		}
		for _, group := range [][]intel.Tool{intel.Tools} {
			for _, t := range group {
				var parts []string
				for _, id := range t.Techniques {
					if tech := intel.ByID[id]; tech != nil {
						parts = append(parts, id+" "+tech.Name)
					}
				}
				src := intel.Source
				if t.URL != "" {
					src = t.URL
				}
				if err := k.put(tx, "tool", t.Name, t.Name, fmt.Sprintf("%s tool, scope %s. %s", t.Tactic, t.Scope, strings.Join(parts, " ")),
					map[string]any{"tactic": t.Tactic, "scope": t.Scope, "techniques": t.Techniques, "source": src}); err != nil {
					return err
				}
				n++
			}
		}
		return nil
	})
	return n, err
}

// AddFindings replaces the indexed findings with this infra's.
func (k *KB) AddFindings(fs []rules.Finding) (int, error) {
	err := k.tx(func(tx *sql.Tx) error {
		for _, q := range []string{"DELETE FROM item WHERE kind='finding'", "DELETE FROM item_fts WHERE kind='finding'"} {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		for i, f := range fs {
			if err := k.put(tx, "finding", fmt.Sprint(i), f.RuleID+" "+f.Resource, fmt.Sprintf("%s. %s. %s", f.Title, f.Detail, f.Solution), f); err != nil {
				return err
			}
		}
		return nil
	})
	return len(fs), err
}

// ImportJSONL adds tools, one JSON object per line: {"name","url","description","tactic","techniques"}.
func (k *KB) ImportJSONL(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	err = k.tx(func(tx *sql.Tx) error {
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var d struct {
				Name, URL, Description, Tactic, Scope string
				Techniques                            []string
			}
			if err := json.Unmarshal([]byte(line), &d); err != nil {
				return fmt.Errorf("line %d: %v", n+1, err)
			}
			name := strings.TrimSpace(d.Name)
			if name == "" {
				continue
			}
			techs := []string{}
			var parts []string
			for _, t := range d.Techniques {
				if tech := intel.ByID[t]; tech != nil {
					techs = append(techs, t)
					parts = append(parts, t+" "+tech.Name)
				}
			}
			body := strings.Join([]string{d.Description, d.Tactic, strings.Join(parts, " ")}, " ")
			if len(body) > 2000 {
				body = body[:2000]
			}
			scope := d.Scope
			if scope == "" {
				scope = "unknown"
			}
			if err := k.put(tx, "tool", name, name, body, map[string]any{"tactic": d.Tactic, "scope": scope,
				"techniques": techs, "source": d.URL}); err != nil {
				return err
			}
			n++
		}
		return sc.Err()
	})
	return n, err
}

// Stats counts items by kind.
func (k *KB) Stats() map[string]int {
	out := map[string]int{}
	rows, err := k.db.Query("SELECT kind, COUNT(*) FROM item GROUP BY kind")
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var kind string
		var n int
		_ = rows.Scan(&kind, &n)
		out[kind] = n
	}
	return out
}

// Hit is one search result.
type Hit struct {
	Kind, Key, Title string
	Data             map[string]any
}

// Search runs a full-text search (user words are quoted: they cannot inject FTS syntax).
func (k *KB) Search(question string, limit int) ([]Hit, error) {
	var words []string
	seen := map[string]bool{}
	for _, w := range word.FindAllString(strings.ToLower(question), -1) {
		repl, ok := Synonyms[w]
		if !ok {
			repl = w
		}
		for _, x := range strings.Fields(repl) {
			if len(x) > 1 && !seen[x] {
				seen[x] = true
				words = append(words, x)
			}
		}
	}
	if len(words) == 0 {
		return nil, nil
	}
	var q []string
	for _, w := range words {
		q = append(q, `"`+strings.ReplaceAll(w, `"`, ``)+`"*`)
	}
	rows, err := k.db.Query(`SELECT i.kind, i.key, i.title, i.data FROM item_fts f JOIN item i ON i.kind=f.kind AND i.key=f.key
		WHERE item_fts MATCH ? ORDER BY bm25(item_fts, 0, 0, 3.0, 1.0) LIMIT ?`, strings.Join(q, " OR "), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Hit
	for rows.Next() {
		var h Hit
		var data string
		if err := rows.Scan(&h.Kind, &h.Key, &h.Title, &data); err != nil {
			return out, err
		}
		_ = json.Unmarshal([]byte(data), &h.Data)
		out = append(out, h)
	}
	return out, rows.Err()
}

// Fix is one answer line.
type Fix struct {
	Rule            string `json:"rule"`
	Solution        string `json:"solution"`
	AutoFix         bool   `json:"auto_fix"`
	OpenInYourInfra bool   `json:"open_in_your_infra"`
}

// Answer is solution first: which fixes stop it, then why, with every source named.
type Answer struct {
	Question   string   `json:"question"`
	Fixes      []Fix    `json:"fixes"`
	Techniques []string `json:"techniques"`
	Tools      []string `json:"tools"`
	Findings   []string `json:"findings"`
	Sources    []string `json:"sources"`
}

func strs(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, fmt.Sprint(x))
	}
	return out
}

// Answer a question.
func (k *KB) Answer(question string) (Answer, error) {
	hits, err := k.Search(question, 8)
	if err != nil {
		return Answer{}, err
	}
	a := Answer{Question: question, Fixes: []Fix{}, Techniques: []string{}, Tools: []string{}, Findings: []string{}, Sources: []string{}}
	sol := map[string]string{}
	var order []string
	add := func(r, s string) {
		if _, ok := sol[r]; !ok {
			sol[r] = s
			order = append(order, r)
		}
	}
	solution := func(r string) string {
		if rule := rules.ByID[r]; rule != nil {
			return rule.Solution
		}
		return ""
	}
	for _, h := range hits {
		a.Sources = append(a.Sources, h.Kind+":"+h.Key)
		switch h.Kind {
		case "rule":
			if _, ok := sol[h.Key]; !ok {
				order = append(order, h.Key)
			}
			sol[h.Key] = fmt.Sprint(h.Data["solution"])
		case "technique":
			a.Techniques = append(a.Techniques, h.Key)
			for _, r := range strs(h.Data["rules"]) {
				add(r, solution(r))
			}
		case "tool":
			a.Tools = append(a.Tools, h.Key)
			for _, t := range strs(h.Data["techniques"]) {
				if tech := intel.ByID[t]; tech != nil {
					for _, r := range tech.BlockedBy {
						add(r, solution(r))
					}
				}
			}
		case "finding":
			a.Findings = append(a.Findings, h.Title)
			add(fmt.Sprint(h.Data["rule_id"]), fmt.Sprint(h.Data["solution"]))
		}
	}
	open := map[string]bool{}
	if rows, err := k.db.Query("SELECT DISTINCT json_extract(data, '$.rule_id') FROM item WHERE kind='finding'"); err == nil {
		for rows.Next() {
			var r sql.NullString
			_ = rows.Scan(&r)
			open[r.String] = true
		}
		rows.Close()
	}
	for _, r := range order {
		a.Fixes = append(a.Fixes, Fix{r, sol[r], rules.ByID[r] != nil && rules.ByID[r].Fix != nil, open[r]})
	}
	sort.SliceStable(a.Fixes, func(i, j int) bool {
		x, y := a.Fixes[i], a.Fixes[j]
		if x.OpenInYourInfra != y.OpenInYourInfra {
			return x.OpenInYourInfra
		}
		if x.AutoFix != y.AutoFix {
			return x.AutoFix
		}
		return x.Rule < y.Rule
	})
	return a, nil
}
