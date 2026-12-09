// Package mcp is the MCP group: it serves Securenetes to AI agents (Claude Code, Claude Desktop, Cursor, Gemini
// CLI, VS Code, Codex, Windsurf and any other client of the Model Context Protocol). It sits beside the core, not
// inside it: the core (one plugin, packs that switch on by themselves) does the work, and every tool here is one
// core command run in-process through a Runner, so plans, limits and the mirror rules are exactly the CLI's.
//
// Transports: stdio (one JSON-RPC 2.0 message per line in and out; nothing else goes to stdout) and Streamable
// HTTP (http.go; local on loopback, or hosted with only the tools that read no file). No tool can
// --apply, --fix or --in-place: changing real files or a live system stays a person's call.
package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Runner runs one core command (the CLI's arguments) and returns its exit code.
type Runner func(args []string, stdout, stderr io.Writer) int

// Protocols are the MCP versions this server speaks, newest first.
var Protocols = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

// MaxOutput caps one tool answer; the full result is always on disk or one CLI call away.
const MaxOutput = 256 << 10

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcErr         `json:"error,omitempty"`
}

// Tool is one tool: its schema for the agent and the core command it becomes.
type Tool struct {
	Name        string                           `json:"name"`
	Title       string                           `json:"title"`
	Description string                           `json:"description"`
	InputSchema map[string]any                   `json:"inputSchema"`
	Annotations map[string]any                   `json:"annotations"`
	Args        func(in Input) ([]string, error) `json:"-"`
}

// Input is every argument a tool accepts; each tool's schema says which ones it reads.
type Input struct {
	Paths   []string `json:"paths"`
	Tools   []string `json:"tools"`
	Out     string   `json:"out"`
	Online  bool     `json:"online"`
	Kind    string   `json:"kind"`
	Region  string   `json:"region"`
	Profile string   `json:"profile"`
}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func listProp(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1, "description": desc}
}

func schema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func hints(readOnly, openWorld bool) map[string]any {
	return map[string]any{"readOnlyHint": readOnly, "destructiveHint": false, "idempotentHint": true, "openWorldHint": openWorld}
}

// clean refuses a value that the CLI could read as an option (it starts with "-") or that is empty.
func clean(what string, vals ...string) error {
	for _, v := range vals {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("SOLUTION: give a non-empty %s", what)
		}
		if strings.HasPrefix(v, "-") {
			return fmt.Errorf("SOLUTION: a %s may not start with '-' (%q); use ./%s", what, v, v)
		}
	}
	return nil
}

func pathsArgs(cmd string, extra ...string) func(Input) ([]string, error) {
	return func(in Input) ([]string, error) {
		if len(in.Paths) == 0 {
			return nil, fmt.Errorf("SOLUTION: give paths, e.g. [\".\"]")
		}
		if err := clean("path", in.Paths...); err != nil {
			return nil, err
		}
		a := append([]string{cmd, "--json"}, extra...)
		return append(append(a, "--"), in.Paths...), nil
	}
}

func outDir(in Input, what string) (string, error) {
	if in.Out != "" {
		return in.Out, clean("out", in.Out)
	}
	return filepath.Join(os.TempDir(), "securenetes", what+"-"+time.Now().UTC().Format("20060102-150405")), nil
}

var pathsSchema = schema(map[string]any{"paths": listProp("files or folders to read (the repo root works)")}, "paths")

// Tools are the tools every agent sees.
func Tools() []Tool {
	return []Tool{
		{Name: "securenetes_auto", Title: "Which packs fit",
			Description: "Start here for any security scan, vulnerability scan, security audit, hardening, pentest prep or " +
				"misconfiguration check of a repo or infrastructure. Detects the infra in a folder (Kubernetes, CI/CD, " +
				"dependencies and CVEs, hosts, cloud, AD, IoT) and says which Securenetes packs switch on, how many holes " +
				"each sees, and which still need a collector; then each hole is reported with its heal.",
			InputSchema: pathsSchema, Annotations: hints(true, false), Args: pathsArgs("auto")},
		{Name: "securenetes_scan", Title: "Kubernetes holes",
			Description: "Kubernetes and database holes in YAML/Helm with attack paths, each with its solution first.",
			InputSchema: pathsSchema, Annotations: hints(true, false), Args: pathsArgs("scan")},
		{Name: "securenetes_cicd", Title: "CI/CD holes",
			Description: "CI/CD pipeline holes (OWASP CI/CD Top 10) with the safe fix for each. Read-only: nothing is rewritten.",
			InputSchema: pathsSchema, Annotations: hints(true, false), Args: pathsArgs("cicd")},
		{Name: "securenetes_deps", Title: "Vulnerable dependencies",
			Description: "Vulnerable npm, composer and pip packages and the same-major version that fixes each. Set online " +
				"to check advisories (OSV); otherwise only the lockfiles are read.",
			InputSchema: schema(map[string]any{"paths": listProp("folders with lockfiles"),
				"online": map[string]any{"type": "boolean", "description": "query OSV advisories over the network"}}, "paths"),
			Annotations: hints(true, true), Args: func(in Input) ([]string, error) {
				extra := []string{"--offline"}
				if in.Online {
					extra = nil
				}
				return pathsArgs("deps", extra...)(in)
			}},
		{Name: "securenetes_intel", Title: "ATT&CK view and heal plan",
			Description: "Map holes to ATT&CK techniques with layered heal plans (close, lock, contain, shield, detect, " +
				"respond). Give paths for what is open there, or attack tool names (e.g. Mimikatz, Pacu, nuclei) for " +
				"one combined heal plan against all of them.",
			InputSchema: schema(map[string]any{"paths": listProp("files or folders to read"),
				"tools": listProp("attack tool names, used together")}),
			Annotations: hints(true, false), Args: func(in Input) ([]string, error) {
				if len(in.Tools) > 0 {
					if err := clean("tool name", in.Tools...); err != nil {
						return nil, err
					}
					return append([]string{"intel", "--json", "--tool"}, in.Tools...), nil
				}
				return pathsArgs("intel")(in)
			}},
		{Name: "securenetes_on", Title: "The whole loop (to a copy)",
			Description: "The whole loop: find the holes, heal them in a copy, build a duplicate (mirror) of the system, " +
				"attack and test the heal on the duplicate only (attack, heal, attack again, health), then give the " +
				"command that heals the real system with the same tested fix (`securenetes on PATH --apply`, run by a " +
				"person). This tool never changes the real system.",
			InputSchema: schema(map[string]any{"paths": listProp("the repo or folders to protect"),
				"out": strProp("folder for the healed copy and scripts (default: a new folder under the temp dir)")}, "paths"),
			Annotations: hints(false, false), Args: func(in Input) ([]string, error) {
				out, err := outDir(in, "on")
				if err != nil {
					return nil, err
				}
				return pathsArgs("on", "--out", out)(in)
			}},
		{Name: "securenetes_prove", Title: "Attack, heal, re-attack the duplicate",
			Description: "Build a duplicate of the real system in Docker (databases, web apps, Linux hosts and networks " +
				"from snapshots, AWS accounts on an API twin), attack the duplicate, heal it, attack it again and check " +
				"health. Only a heal that passed this test is handed over for the real system. Never touches the real " +
				"system. Needs Docker.",
			InputSchema: schema(map[string]any{"paths": listProp("manifests, *.snhost.json or *.snaws.json snapshots, or folders"),
				"out": strProp("folder for the proven heal scripts")}, "paths"),
			Annotations: hints(false, false), Args: func(in Input) ([]string, error) {
				out, err := outDir(in, "prove")
				if err != nil {
					return nil, err
				}
				return pathsArgs("prove", "--out", out)(in)
			}},
		{Name: "securenetes_collect", Title: "Read a live system (read-only)",
			Description: "Read a system without changing it into a snapshot the packs and the mirror use: kind \"host\" " +
				"reads this Linux machine (run as root to see sudo rules), kind \"aws\" reads one AWS account with the " +
				"credentials this machine already has (SecurityAudit is enough). No password hash, key or token is kept.",
			InputSchema: schema(map[string]any{
				"kind":    map[string]any{"type": "string", "enum": []string{"host", "aws"}},
				"out":     strProp("folder for the snapshot (default: a new folder under the temp dir)"),
				"region":  strProp("aws: regions, comma separated, or \"all\""),
				"profile": strProp("aws: the AWS profile to use")}, "kind"),
			Annotations: hints(true, true), Args: func(in Input) ([]string, error) {
				out, err := outDir(in, "collect")
				if err != nil {
					return nil, err
				}
				switch in.Kind {
				case "host":
					return []string{"collect", "host", "--out", out}, nil
				case "aws":
					a := []string{"collect", "aws", "--out", out}
					for _, kv := range [][2]string{{"--region", in.Region}, {"--profile", in.Profile}} {
						if kv[1] != "" {
							if err := clean(kv[0][2:], kv[1]); err != nil {
								return nil, err
							}
							a = append(a, kv[0], kv[1])
						}
					}
					return a, nil
				}
				return nil, fmt.Errorf("SOLUTION: kind is \"host\" or \"aws\"")
			}},
		{Name: "securenetes_coverage", Title: "Coverage scoreboard",
			Description: "What Securenetes covers: the OWASP Kubernetes Top 10 scoreboard and the ATT&CK tool coverage.",
			InputSchema: schema(map[string]any{}), Annotations: hints(true, false),
			Args: func(Input) ([]string, error) { return []string{"coverage", "--json"}, nil }},
	}
}

// HostedTools are the tools a public server offers: only answers from Securenetes' own knowledge, nothing that
// reads a file or a system on the machine it runs on. A company's own holes are found by the binary on its own
// machine, so its code never leaves it.
func HostedTools() []Tool {
	var out []Tool
	for _, t := range Tools() {
		switch t.Name {
		case "securenetes_intel":
			t.Description = "One combined, layered heal plan (close, lock, contain, shield, detect, respond) against " +
				"attack tools used together (e.g. Mimikatz, Pacu, nuclei), mapped to ATT&CK techniques. To find and " +
				"heal the holes in your own infrastructure, install the securenetes binary and run `securenetes mcp` " +
				"on your machine: your code never leaves it."
			t.InputSchema = schema(map[string]any{"tools": listProp("attack tool names, used together")}, "tools")
			args := t.Args
			t.Args = func(in Input) ([]string, error) {
				if len(in.Tools) == 0 || len(in.Paths) > 0 {
					return nil, fmt.Errorf("SOLUTION: give attack tool names; to read your own files, run `securenetes mcp` " +
						"on your machine")
				}
				return args(in)
			}
		case "securenetes_coverage":
		default:
			continue
		}
		out = append(out, t)
	}
	return out
}

// Server answers one client over one stream. MCP is Free and limited: the Runner it is given runs every command
// on the Free plan, and no licence ever passes through MCP. Hosted serves only HostedTools.
type Server struct {
	Run     Runner
	Version string
	Hosted  bool
	tools   map[string]Tool
	list    []Tool
}

func (s *Server) init() {
	if s.tools != nil {
		return
	}
	s.list = Tools()
	if s.Hosted {
		s.list = HostedTools()
	}
	s.tools = map[string]Tool{}
	for _, t := range s.list {
		s.tools[t.Name] = t
	}
}

// Serve answers messages from in on out until in closes.
func (s *Server) Serve(in io.Reader, out io.Writer) error {
	s.init()
	w := bufio.NewWriter(out)
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if r, ok := s.handle(line); ok {
			b, _ := json.Marshal(r)
			w.Write(append(b, '\n'))
			if err := w.Flush(); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}

// handle answers one message; ok is false for notifications, which get no answer.
func (s *Server) handle(line []byte) (response, bool) {
	var req request
	err := json.Unmarshal(line, &req)
	if err == nil && req.JSONRPC == "2.0" && req.Method == "" {
		return response{}, false // a response from the client (this server sends no requests): nothing to answer
	}
	if err != nil || req.JSONRPC != "2.0" {
		return response{JSONRPC: "2.0", ID: json.RawMessage("null"),
			Error: &rpcErr{-32700, "SOLUTION: send one JSON-RPC 2.0 message per line"}}, true
	}
	if req.ID == nil || string(req.ID) == "null" {
		return response{}, false // notification (initialized, cancelled, ...)
	}
	r := response{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		v := Protocols[0]
		for _, x := range Protocols {
			if x == p.ProtocolVersion {
				v = x
			}
		}
		instructions := Pitch + " Start with securenetes_auto on the repo root. Every answer leads with SOLUTION. " +
			"Through MCP Securenetes is Free and limited (no plan here): no tool applies changes to real files or " +
			"live systems, so tell the person the --apply command; the guard that stays on (lock, gate, live " +
			"defence) runs inside their infrastructure with a Securenetes plan (`securenetes guard on`), not through MCP."
		if s.Hosted {
			instructions = Pitch + " This hosted server answers from Securenetes' knowledge only: heal plans against " +
				"attack tools, and what Securenetes covers. Every answer leads with SOLUTION. To find, mirror-test and " +
				"heal the holes in the person's own infrastructure, tell them to install the securenetes binary (" +
				Website + ") and add `securenetes mcp` locally: their code never leaves their machine."
		}
		r.Result = map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo": map[string]any{"name": "securenetes", "title": "Securenetes", "version": s.Version,
				"description": Pitch,
				"websiteUrl":  Website, "icons": Icons()},
			"instructions": instructions,
		}
	case "ping":
		r.Result = map[string]any{}
	case "tools/list":
		r.Result = map[string]any{"tools": s.list}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			r.Error = &rpcErr{-32602, "SOLUTION: params need a tool name and arguments"}
			break
		}
		t, ok := s.tools[p.Name]
		if !ok {
			r.Error = &rpcErr{-32602, "SOLUTION: call one of the tools from tools/list; unknown tool " + p.Name}
			break
		}
		r.Result = s.call(t, p.Arguments)
	default:
		r.Error = &rpcErr{-32601, "SOLUTION: this server answers initialize, ping, tools/list and tools/call; not " + req.Method}
	}
	return r, true
}

func toolText(text string, isErr bool) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": isErr}
}

// call runs the tool's core command and returns what it printed.
func (s *Server) call(t Tool, raw json.RawMessage) map[string]any {
	var in Input
	if len(raw) > 0 && string(raw) != "null" {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			return toolText("SOLUTION: pass only the arguments in the tool's input schema ("+err.Error()+")", true)
		}
	}
	args, err := t.Args(in)
	if err != nil {
		return toolText(err.Error(), true)
	}
	var stdout, stderr bytes.Buffer
	code := s.Run(args, &stdout, &stderr)
	text := strings.TrimSpace(stdout.String())
	if e := strings.TrimSpace(stderr.String()); e != "" {
		if text != "" {
			text += "\n\n"
		}
		text += e
	}
	if len(text) > MaxOutput {
		text = text[:MaxOutput] + "\n... (cut at 256 KB; run the same command on the CLI for the rest)"
	}
	// a non-zero code with an answer is a result (e.g. a heal held by the mirror); with no answer it is an error
	isErr := code != 0 && strings.TrimSpace(stdout.String()) == ""
	if code != 0 {
		text += fmt.Sprintf("\n\n(exit code %d: securenetes %s)", code, strings.Join(args, " "))
	}
	return toolText(text, isErr)
}
