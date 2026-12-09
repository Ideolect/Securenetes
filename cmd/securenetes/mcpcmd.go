package main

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

// The MCP server: any AI agent that speaks the Model Context Protocol (Claude Code, Claude Desktop and others)
// runs Securenetes as tools. Transport is stdio: one JSON-RPC 2.0 message per line in and out; nothing else is
// written to stdout. Every tool is the same CLI command run in-process, so plans, limits and the mirror rules are
// the same as on the command line. No tool can --apply: changing real files or a live system stays a person's call.

// mcpProtocols are the protocol versions this server speaks, newest first.
var mcpProtocols = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

// mcpMaxOutput caps one tool answer; the full result is always on disk or one CLI call away.
const mcpMaxOutput = 256 << 10

type mcpReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpErr         `json:"error,omitempty"`
}

// mcpTool is one tool: its schema for the agent and the CLI arguments it becomes.
type mcpTool struct {
	Name        string         `json:"name"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations"`
	args        func(in mcpArgs) ([]string, error)
}

type mcpArgs struct {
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

func pathsArgs(cmd string, extra ...string) func(mcpArgs) ([]string, error) {
	return func(in mcpArgs) ([]string, error) {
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

func outDir(in mcpArgs, what string) (string, error) {
	if in.Out != "" {
		return in.Out, clean("out", in.Out)
	}
	return filepath.Join(os.TempDir(), "securenetes", what+"-"+time.Now().UTC().Format("20060102-150405")), nil
}

var pathsSchema = schema(map[string]any{"paths": listProp("files or folders to read (the repo root works)")}, "paths")

func mcpTools() []mcpTool {
	return []mcpTool{
		{Name: "securenetes_auto", Title: "Which packs fit",
			Description: "Detect the infra in a folder (Kubernetes, CI/CD, dependencies, hosts, cloud, AD, IoT) and say which " +
				"Securenetes packs switch on, how many holes each sees, and which still need a collector. Start here.",
			InputSchema: pathsSchema, Annotations: hints(true, false), args: pathsArgs("auto")},
		{Name: "securenetes_scan", Title: "Kubernetes holes",
			Description: "Kubernetes and database holes in YAML/Helm with attack paths, each with its solution first.",
			InputSchema: pathsSchema, Annotations: hints(true, false), args: pathsArgs("scan")},
		{Name: "securenetes_cicd", Title: "CI/CD holes",
			Description: "CI/CD pipeline holes (OWASP CI/CD Top 10) with the safe fix for each. Read-only: nothing is rewritten.",
			InputSchema: pathsSchema, Annotations: hints(true, false), args: pathsArgs("cicd")},
		{Name: "securenetes_deps", Title: "Vulnerable dependencies",
			Description: "Vulnerable npm, composer and pip packages and the same-major version that fixes each. Set online " +
				"to check advisories (OSV); otherwise only the lockfiles are read.",
			InputSchema: schema(map[string]any{"paths": listProp("folders with lockfiles"),
				"online": map[string]any{"type": "boolean", "description": "query OSV advisories over the network"}}, "paths"),
			Annotations: hints(true, true), args: func(in mcpArgs) ([]string, error) {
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
			Annotations: hints(true, false), args: func(in mcpArgs) ([]string, error) {
				if len(in.Tools) > 0 {
					if err := clean("tool name", in.Tools...); err != nil {
						return nil, err
					}
					return append([]string{"intel", "--json", "--tool"}, in.Tools...), nil
				}
				return pathsArgs("intel")(in)
			}},
		{Name: "securenetes_on", Title: "The whole loop (to a copy)",
			Description: "Securenetes switched on: analyze, select packs, scan, heal into a copy, runtime defences, mirror " +
				"(the duplicate is attacked, healed and attacked again), lock. Never applies to real files or systems: a " +
				"person runs `securenetes on PATH --apply` after reading the result. Plan limits decide how far it goes.",
			InputSchema: schema(map[string]any{"paths": listProp("the repo or folders to protect"),
				"out": strProp("folder for the healed copy and scripts (default: a new folder under the temp dir)")}, "paths"),
			Annotations: hints(false, false), args: func(in mcpArgs) ([]string, error) {
				out, err := outDir(in, "on")
				if err != nil {
					return nil, err
				}
				a, err := pathsArgs("on", "--out", out)(in)
				return a, err
			}},
		{Name: "securenetes_prove", Title: "Attack, heal, re-attack the duplicate",
			Description: "Build real duplicates in Docker (databases, web apps, Linux hosts and networks from snapshots, " +
				"AWS accounts on an API twin), attack them, run the heal, attack again and check health. Never touches " +
				"the live system. Needs Docker and a paid plan.",
			InputSchema: schema(map[string]any{"paths": listProp("manifests, *.snhost.json or *.snaws.json snapshots, or folders"),
				"out": strProp("folder for the proven heal scripts")}, "paths"),
			Annotations: hints(false, false), args: func(in mcpArgs) ([]string, error) {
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
			Annotations: hints(true, true), args: func(in mcpArgs) ([]string, error) {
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
			args: func(mcpArgs) ([]string, error) { return []string{"coverage", "--json"}, nil }},
	}
}

// mcpServer answers one client over one stream.
type mcpServer struct {
	lic   string
	out   *bufio.Writer
	tools map[string]mcpTool
	list  []mcpTool
}

// cmdMCP serves the tools on stdin/stdout until the client closes stdin.
func cmdMCP(c *ctx, args []string, lic string) (int, error) {
	if len(args) > 0 {
		return 0, refuse("run `securenetes mcp` with no arguments; add it to an agent, e.g. "+
			"`claude mcp add securenetes -- securenetes mcp`.", "unexpected arguments: "+strings.Join(args, " "))
	}
	return exitOK, serveMCP(os.Stdin, c.stdout, lic)
}

func serveMCP(in io.Reader, out io.Writer, lic string) error {
	s := &mcpServer{lic: lic, out: bufio.NewWriter(out), tools: map[string]mcpTool{}, list: mcpTools()}
	for _, t := range s.list {
		s.tools[t.Name] = t
	}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if r, ok := s.handle(line); ok {
			b, _ := json.Marshal(r)
			s.out.Write(append(b, '\n'))
			if err := s.out.Flush(); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}

// handle answers one message; ok is false for notifications, which get no answer.
func (s *mcpServer) handle(line []byte) (mcpResp, bool) {
	var req mcpReq
	if err := json.Unmarshal(line, &req); err != nil || req.JSONRPC != "2.0" || req.Method == "" {
		if err == nil && req.ID == nil && req.Method == "" {
			return mcpResp{}, false // a response from the client (we send no requests): nothing to answer
		}
		return mcpResp{JSONRPC: "2.0", ID: json.RawMessage("null"),
			Error: &mcpErr{-32700, "SOLUTION: send one JSON-RPC 2.0 message per line"}}, true
	}
	if req.ID == nil || string(req.ID) == "null" {
		return mcpResp{}, false // notification (initialized, cancelled, ...)
	}
	r := mcpResp{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		v := mcpProtocols[0]
		for _, x := range mcpProtocols {
			if x == p.ProtocolVersion {
				v = x
			}
		}
		r.Result = map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "securenetes", "title": "Securenetes", "version": version},
			"instructions": "Securenetes finds the holes in infrastructure, proves each heal on a duplicate (never the " +
				"live system) and locks it. Start with securenetes_auto on the repo root. Every answer leads with " +
				"SOLUTION. No tool applies changes to real files or live systems: tell the person the --apply command.",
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
			r.Error = &mcpErr{-32602, "SOLUTION: params need a tool name and arguments"}
			break
		}
		t, ok := s.tools[p.Name]
		if !ok {
			r.Error = &mcpErr{-32602, "SOLUTION: call one of the tools from tools/list; unknown tool " + p.Name}
			break
		}
		r.Result = s.call(t, p.Arguments)
	default:
		r.Error = &mcpErr{-32601, "SOLUTION: this server answers initialize, ping, tools/list and tools/call; not " + req.Method}
	}
	return r, true
}

func toolText(text string, isErr bool) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": isErr}
}

// call runs the tool's CLI command in-process and returns what it printed.
func (s *mcpServer) call(t mcpTool, raw json.RawMessage) map[string]any {
	var in mcpArgs
	if len(raw) > 0 && string(raw) != "null" {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			return toolText("SOLUTION: pass only the arguments in the tool's input schema ("+err.Error()+")", true)
		}
	}
	args, err := t.args(in)
	if err != nil {
		return toolText(err.Error(), true)
	}
	if s.lic != "" {
		args = append([]string{"--license", s.lic}, args...)
	}
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	text := strings.TrimSpace(stdout.String())
	if e := strings.TrimSpace(stderr.String()); e != "" {
		if text != "" {
			text += "\n\n"
		}
		text += e
	}
	if len(text) > mcpMaxOutput {
		text = text[:mcpMaxOutput] + "\n... (cut at 256 KB; run the same command on the CLI for the rest)"
	}
	// a non-zero code with an answer is a result (e.g. a heal held by the mirror); with no answer it is an error
	isErr := code != exitOK && strings.TrimSpace(stdout.String()) == ""
	if code != exitOK {
		text += fmt.Sprintf("\n\n(exit code %d: securenetes %s)", code, strings.Join(redact(args), " "))
	}
	return toolText(text, isErr)
}

// redact hides the licence token when a command is echoed back.
func redact(args []string) []string {
	out := append([]string(nil), args...)
	for i := range out {
		if i > 0 && out[i-1] == "--license" {
			out[i] = "***"
		}
	}
	return out
}
