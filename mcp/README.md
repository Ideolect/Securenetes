<p align="center"><img src="assets/icon.png" width="96" alt="Securenetes logo"></p>

# Securenetes for AI agents (the MCP group)

SOLUTION: install the `securenetes` binary, then add it to your agent with one line below. Your agent can then find
the holes in your infrastructure, prove every heal on a duplicate and lock it, without touching the live system.

The MCP group sits **beside the core, never inside it**. The core is Securenetes' skeleton (one plugin, packs that
switch on by themselves, the loop with the mirror in the middle). This group only relays what the core says: every
tool is one core command, and no tool can apply anything to real files or live systems.

## 1. Get the binary

Download it for your platform from the [latest release](https://github.com/mzpworkspace/Securenetes/releases/latest)
and put it on your PATH, or build it: `CGO_ENABLED=0 go build -o securenetes ./cmd/securenetes`.
Through MCP Securenetes is **Free and limited**: no account, no licence, nothing secret in any agent config. The
guard that stays on (lock, gate, live defence) comes with a Securenetes plan and runs inside your infrastructure,
not through MCP.

## 2. Add it to your agent

| Agent | How |
|---|---|
| Claude Code | `/plugin install securenetes --marketplace mzpworkspace/securenetes` (tools + skill), or `claude mcp add --transport stdio securenetes -- securenetes mcp` |
| Claude Desktop | double-click `securenetes-<os>-<arch>.mcpb` from the release (one click, binary included), or `securenetes mcp config claude-desktop` |
| Cursor | `securenetes mcp config cursor` (one-click link), or copy [`cursor/mcp.json`](cursor/mcp.json) to `.cursor/mcp.json` |
| Gemini CLI | `gemini extensions install https://github.com/mzpworkspace/Securenetes` |
| VS Code (Copilot agent mode) | copy [`vscode/mcp.json`](vscode/mcp.json) to `.vscode/mcp.json` |
| Codex CLI | `securenetes mcp config codex` (for `~/.codex/config.toml`) |
| Windsurf, any other MCP client | `securenetes mcp config windsurf` / `securenetes mcp config other` |

`securenetes mcp config` prints every one of these; the files here are tested to be exactly what it prints.

## 3. Tools

| Tool | What it does |
|---|---|
| `securenetes_auto` | which packs fit the folder, holes per pack, which need a collector (start here) |
| `securenetes_scan`, `securenetes_cicd`, `securenetes_deps` | holes with the solution first (read-only) |
| `securenetes_intel` | ATT&CK view and the layered heal plan, also one plan against several attack tools together |
| `securenetes_on` | the whole loop into a copy: heal, runtime defences, mirror, lock |
| `securenetes_prove` | attack, heal and re-attack real duplicates in Docker (apps, databases, hosts, AWS twin) |
| `securenetes_collect` | read a Linux host or an AWS account into a snapshot, read-only |
| `securenetes_coverage` | what Securenetes covers |

## Safety

- No tool can `--apply`, `--fix` or `--in-place`; the agent hands the person the exact `--apply` command.
- Values that start with `-`, and arguments outside a tool's schema, are refused before anything runs.
- MCP always runs on the Free plan, even on a machine that holds a licence; answers are capped at 256 KB; only
  protocol messages go to stdout.
- Plans and limits are the CLI's: the tools are the same commands.

## Files in this group

| File | For |
|---|---|
| `internal/mcp/` | the server (MCP over stdio, protocol 2024-11-05 to 2025-11-25), the client configs, the `.mcpb` builder |
| `assets/` | the logo (light and dark), also sent to agents in the handshake |
| `claude-plugin/` + `../.claude-plugin/marketplace.json` | the Claude Code plugin and its marketplace |
| `../gemini-extension.json` | the Gemini CLI extension |
| `cursor/`, `vscode/` | ready-made project files |
| `../.github/workflows/release.yml` | on a `v*` tag: binaries for Linux, macOS, Windows (amd64, arm64), one `.mcpb` each, SHA256SUMS |

Build a bundle yourself: `securenetes mcp bundle` (this machine) or
`securenetes mcp bundle --binary dist/securenetes-darwin-arm64 --os darwin --arch arm64 --version v0.1.0`.
