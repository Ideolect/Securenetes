package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/mzpworkspace/securenetes/internal/mcp"
)

// cmdMCP is the MCP group's entry: `securenetes mcp` serves every core command as tools to AI agents over stdio;
// `securenetes mcp config [CLIENT]` prints how to add it to Claude Code, Claude Desktop, Cursor, Gemini CLI,
// VS Code, Codex, Windsurf or any other MCP client (nothing is written).
func cmdMCP(c *ctx, args []string, lic string) (int, error) {
	if len(args) == 0 {
		s := &mcp.Server{Run: run, Licence: lic, Version: version}
		return exitOK, s.Serve(os.Stdin, c.stdout)
	}
	if args[0] != "config" || len(args) > 2 {
		return 0, refuse("run `securenetes mcp` (serve) or `securenetes mcp config [CLIENT]` (how to add it).",
			"unexpected arguments: "+strings.Join(args, " "))
	}
	clients := mcp.Clients()
	if len(args) == 2 {
		cl, ok := mcp.ClientByID(args[1])
		if !ok {
			var ids []string
			for _, x := range clients {
				ids = append(ids, x.ID)
			}
			return 0, refuse("name one of: "+strings.Join(ids, ", ")+".", "unknown client "+args[1])
		}
		clients = []mcp.Client{cl}
	}
	fmt.Fprintln(c.stdout, "SOLUTION: add Securenetes to your agent as below; it then runs every Securenetes tool "+
		"(the licence is read from ~/.config/securenetes/license, never put in these files).")
	for _, cl := range clients {
		fmt.Fprintf(c.stdout, "\n== %s (%s)\n   where: %s\n\n%s", cl.Name, cl.ID, cl.Where, cl.Text)
	}
	return exitOK, nil
}
