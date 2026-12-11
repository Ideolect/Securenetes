package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mzpworkspace/securenetes/internal/agent"
	"github.com/mzpworkspace/securenetes/internal/aikey"
	"github.com/mzpworkspace/securenetes/internal/license"
)

const aiUsage = "securenetes ai status | connect claude|chatgpt|gemini|deepseek [--key-file F] | disconnect NAME|all"

// cmdAI connects a company's own model once: after `ai connect`, every check finds it with nothing to set, and the
// model is told how Securenetes works on every run (its playbook, tools, mirror and budget come with each request).
func cmdAI(c *ctx, args []string) (int, error) {
	o, err := parse(spec{strs: map[string]string{"key-file": ""}, usage: aiUsage}, args, nil)
	if err != nil {
		return 0, err
	}
	if len(o.pos) == 0 {
		return 0, usageErr("ai needs an action: " + aiUsage)
	}
	switch o.pos[0] {
	case "status":
		return aiStatus(c)
	case "connect":
		if len(o.pos) != 2 {
			return 0, usageErr("ai connect needs one of claude, chatgpt, gemini, deepseek")
		}
		s, ok := aikey.Find(o.pos[1])
		if !ok {
			return 0, usageErr("ai connect: claude, chatgpt, gemini or deepseek (a Securenetes plan's own AI needs only `securenetes license login`)")
		}
		var key string
		if f := o.str("key-file"); f != "" {
			b, err := os.ReadFile(f)
			if err != nil {
				return 0, err
			}
			key = string(b)
		} else {
			fmt.Fprintf(c.stderr, "Paste your %s API key (from %s) and press Enter: ", s.Label, s.Get)
			line, err := bufio.NewReader(io.LimitReader(stdin, 4096)).ReadString('\n')
			if err != nil && !errors.Is(err, io.EOF) {
				return 0, err
			}
			fmt.Fprintln(c.stderr)
			key = line
		}
		if err := aikey.Connect(s, key); err != nil {
			fmt.Fprintf(c.stderr, "SOLUTION: copy the whole key from %s and run `securenetes ai connect %s` again.\n    problem:  %v\n",
				s.Get, s.Name, err)
			return exitFailOn, nil
		}
		fmt.Fprintf(c.stdout, "%s connected: saved to %s (only you can read it). The AI hunters and the AI agents in "+
			"`deep` and `ultra` now use it; nothing else to set.\n", s.Label, aikey.Path())
		aikey.Apply()
		return aiStatus(c)
	case "disconnect":
		if len(o.pos) != 2 {
			return 0, usageErr("ai disconnect needs a name or all")
		}
		name := strings.ToLower(o.pos[1])
		if _, ok := aikey.Find(name); !ok && name != "all" {
			return 0, usageErr("ai disconnect: claude, chatgpt, gemini, deepseek or all")
		}
		if err := aikey.Disconnect(name); err != nil {
			return 0, err
		}
		fmt.Fprintf(c.stdout, "%s disconnected (a key set in this shell's environment still counts until you unset it)\n", name)
		return exitOK, nil
	}
	return 0, usageErr("ai action must be status, connect or disconnect")
}

func aiStatus(c *ctx) (int, error) {
	conn, err := aikey.Connected()
	if err != nil {
		return 0, err
	}
	fmt.Fprintln(c.stdout, "AI models (the first connected one thinks; SN_AGENT_MODEL names another model of it):")
	for _, s := range aikey.Services {
		how := conn[s.Name]
		if how == "" {
			how = "not connected (`securenetes ai connect " + s.Name + "`)"
		}
		fmt.Fprintf(c.stdout, "  %-20s %s\n", s.Label, how)
	}
	plan := "not on this machine (`securenetes license login`)"
	if license.Key() != "" {
		plan = "company key saved: part of every paid plan, nothing else to connect"
	}
	fmt.Fprintf(c.stdout, "  %-20s %s\n", "Securenetes AI", plan)
	if m, ok := agent.Choose(); ok {
		fmt.Fprintf(c.stdout, "SOLUTION: the hunters think with %s.\n", m.Name())
	} else {
		fmt.Fprintln(c.stdout, "SOLUTION: connect one: `securenetes ai connect claude` (or chatgpt, gemini, deepseek), or "+
			"`securenetes license login` for Securenetes AI in your plan.")
	}
	return exitOK, nil
}
