package mcp

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

// Command is how every agent starts the server: the one Securenetes binary, `securenetes mcp`. The licence is read
// from the usual place (~/.config/securenetes/license or SECURENETES_LICENSE), so no config carries a secret.
var Command = struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
}{"securenetes", []string{"mcp"}}

// Client is one agent and how to add Securenetes to it.
type Client struct {
	ID    string // for `securenetes mcp config ID`
	Name  string
	Where string // the config file, or the command to run
	Text  string // what to put there
}

func indent(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b) + "\n"
}

func server(extra map[string]any) map[string]any {
	m := map[string]any{"command": Command.Command, "args": Command.Args}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

// MCPServers is the common {"mcpServers": {...}} file (Claude Desktop, Claude Code projects, Gemini, Windsurf).
func MCPServers() string {
	return indent(map[string]any{"mcpServers": map[string]any{"securenetes": server(nil)}})
}

// CursorJSON is .cursor/mcp.json.
func CursorJSON() string {
	return indent(map[string]any{"mcpServers": map[string]any{"securenetes": server(map[string]any{"type": "stdio"})}})
}

// VSCodeJSON is .vscode/mcp.json.
func VSCodeJSON() string {
	return indent(map[string]any{"servers": map[string]any{"securenetes": server(map[string]any{"type": "stdio"})}})
}

// CursorLink is Cursor's one-click install link.
func CursorLink() string {
	b, _ := json.Marshal(server(nil))
	return "cursor://anysphere.cursor-deeplink/mcp/install?name=securenetes&config=" + base64.StdEncoding.EncodeToString(b)
}

// Repo is where agents that install from git fetch the MCP group; Releases has the binaries and bundles.
const (
	Repo     = "mzpworkspace/Securenetes"
	Releases = "https://github.com/" + Repo + "/releases/latest"
)

// Clients are the agents with a known way in; any other MCP client takes Command.
func Clients() []Client {
	return []Client{
		{"claude-code", "Claude Code", "run in a terminal",
			"claude plugin marketplace add " + Repo + "\nclaude plugin install securenetes@securenetes\n" +
				"# or only the server:\nclaude mcp add --transport stdio securenetes -- securenetes mcp\n"},
		{"claude-desktop", "Claude Desktop",
			"one click: securenetes-OS-ARCH.mcpb from " + Releases + " (or `securenetes mcp bundle`); or by hand " +
				"in claude_desktop_config.json (macOS: ~/Library/Application Support/Claude/, Windows: %APPDATA%\\Claude\\)",
			MCPServers()},
		{"cursor", "Cursor", ".cursor/mcp.json in the project, or ~/.cursor/mcp.json for every project",
			CursorJSON() + "# one click: " + CursorLink() + "\n"},
		{"gemini", "Gemini CLI", "run in a terminal",
			"gemini extensions install https://github.com/" + Repo + "\n# or add to ~/.gemini/settings.json:\n" + MCPServers()},
		{"vscode", "VS Code (Copilot agent mode)", ".vscode/mcp.json in the project", VSCodeJSON()},
		{"codex", "Codex CLI", "~/.codex/config.toml",
			fmt.Sprintf("[mcp_servers.securenetes]\ncommand = %q\nargs = [%q]\n", Command.Command, Command.Args[0])},
		{"windsurf", "Windsurf", "~/.codeium/windsurf/mcp_config.json", MCPServers()},
		{"other", "Any other MCP client", "its MCP server list (stdio)",
			fmt.Sprintf("command: %s\nargs: %s\n", Command.Command, strings.Join(Command.Args, " "))},
	}
}

// ClientByID finds a client, case-insensitively.
func ClientByID(id string) (Client, bool) {
	for _, c := range Clients() {
		if strings.EqualFold(c.ID, id) {
			return c, true
		}
	}
	return Client{}, false
}
