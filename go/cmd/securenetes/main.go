// Command securenetes is the single-binary Securenetes engine (Go). It is being ported from the Python
// engine rule by rule; every ported rule must give byte-identical findings (go/parity_test.sh).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/mzpworkspace/securenetes/go/internal/k8s"
	_ "github.com/mzpworkspace/securenetes/go/internal/pack"
	"github.com/mzpworkspace/securenetes/go/internal/rules"
)

var version = "dev"

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "SOLUTION: run `securenetes scan <folder>`.\nusage: securenetes scan [--json] PATH...")
		return 2
	}
	switch args[0] {
	case "version":
		fmt.Fprintln(stdout, "securenetes", version)
		return 0
	case "on":
		return on(args[1:], stdout, stderr)
	case "scan":
		return scan(args[1:], stdout, stderr)
	case "rules":
		ids := make([]string, 0, len(rules.All))
		for _, r := range rules.All {
			ids = append(ids, r.ID)
		}
		_ = json.NewEncoder(stdout).Encode(ids)
		return 0
	}
	fmt.Fprintf(stderr, "SOLUTION: use one of: on, scan, rules, version.\n    problem:  unknown command %q\n", args[0])
	return 2
}

func scan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "machine-readable output")
	failOn := fs.String("fail-on", "high", "exit 1 if a finding is at or above this severity")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "SOLUTION: give manifest files or folders, e.g. `securenetes scan k8s/`.")
		return 2
	}
	docs := k8s.Load(fs.Args(), stderr)
	found := rules.Scan(docs, nil)
	if found == nil {
		found = []rules.Finding{}
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		_ = enc.Encode(map[string]any{"findings": found, "objects": len(docs)})
	} else {
		if len(found) == 0 {
			fmt.Fprintf(stdout, "SOLUTION: nothing to fix. %d objects, no holes.\n", len(docs))
		} else {
			fmt.Fprintf(stdout, "SOLUTION: fix the %d holes below, worst first.\n", len(found))
		}
		for _, f := range found {
			fmt.Fprintf(stdout, "  [%-8s] %s %s: %s\n      fix: %s\n", f.Severity, f.RuleID, f.Resource, f.Detail, f.Solution)
		}
	}
	limit := rules.SeverityOrder[*failOn]
	for _, f := range found {
		if rules.SeverityOrder[f.Severity] >= limit {
			return 1
		}
	}
	return 0
}
