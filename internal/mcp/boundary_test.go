package mcp

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/mzpworkspace/securenetes/"

// imports lists the module-internal imports of every non-test Go file under dir.
func imports(t *testing.T, dir string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, im := range f.Imports {
			path, _ := strconv.Unquote(im.Path.Value)
			if strings.HasPrefix(path, module) {
				out[p] = append(out[p], strings.TrimPrefix(path, module))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The two groups stay apart, so neither can confuse the other:
//   - the core (the skeleton) and its packs (internal/*: rules, heal, mirror, intel, billing ...) never import the MCP group;
//   - the MCP group imports no core package: it only runs core commands through the Runner cmd/ gives it,
//     so it has no security logic of its own to drift from the CLI.
func TestTheCoreAndTheMCPGroupStayApart(t *testing.T) {
	for file, ims := range imports(t, "..") {
		inMCP := strings.HasPrefix(filepath.ToSlash(file), "../mcp/")
		for _, im := range ims {
			if inMCP {
				t.Errorf("%s imports %s: the MCP group may only run core commands through its Runner", file, im)
			} else if im == "internal/mcp" {
				t.Errorf("%s imports the MCP group: the core never depends on it", file)
			}
		}
	}
	// the only door between them is cmd/, which hands the core's run() to the MCP server
	found := false
	for file, ims := range imports(t, "../../cmd") {
		for _, im := range ims {
			found = found || (im == "internal/mcp" && strings.HasSuffix(file, "mcpcmd.go"))
		}
	}
	if !found {
		t.Error("cmd/securenetes/mcpcmd.go must be the one place that wires the core into the MCP group")
	}
}
