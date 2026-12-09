package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/mzpworkspace/securenetes/internal/mcp"
)

// cmdMCP is the MCP group's one door into the core:
//
//	securenetes mcp                     serve the core's Free loop as tools to AI agents over stdio
//	securenetes mcp config [CLIENT]     how to add it to Claude Code, Claude Desktop, Cursor, Gemini CLI, ... (prints only)
//	securenetes mcp bundle [--binary P --os O --version V --out DIR]   the one-click .mcpb for Claude Desktop
//
// MCP is Free and limited, with no plan behind it: every tool runs on the Free plan even on a machine that holds
// a licence. A plan's guard (lock, gate, live defence) runs inside the company's infrastructure, not through MCP.
func cmdMCP(c *ctx, args []string) (int, error) {
	if len(args) == 0 {
		s := &mcp.Server{Run: runFree, Version: version}
		return exitOK, s.Serve(os.Stdin, c.stdout)
	}
	switch args[0] {
	case "--http":
		return mcpHTTP(c, args)
	case "config":
		return mcpConfig(c, args[1:])
	case "bundle":
		return mcpBundle(c, args[1:])
	}
	return 0, refuse("run `securenetes mcp` (serve), `securenetes mcp config [CLIENT]` or `securenetes mcp bundle`.",
		"unexpected arguments: "+strings.Join(args, " "))
}

// mcpHTTP serves MCP over Streamable HTTP until SIGINT/SIGTERM, then lets running calls finish (30 s at most).
// Without --hosted it reads this machine's files, so it binds only to loopback; --hosted is the public door with
// only the tools that read no file (behind a TLS proxy such as Caddy; --trust-proxy reads its X-Forwarded-For).
func mcpHTTP(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"hosted", "trust-proxy"}, strs: map[string]string{"http": ""},
		usage: "securenetes mcp --http HOST:PORT [--hosted [--trust-proxy]]"}, args, nil)
	if err != nil {
		return 0, err
	}
	addr := o.str("http")
	if !o.b["hosted"] {
		if err := mcp.LoopbackOnly(addr); err != nil {
			return 0, refuse(strings.TrimPrefix(err.Error(), "SOLUTION: "), addr+" is not this machine only.")
		}
	} else if _, _, err := net.SplitHostPort(addr); err != nil {
		return 0, refuse("give host:port, e.g. 127.0.0.1:7777 behind your TLS proxy.", err.Error())
	}
	h := &mcp.HTTP{Server: &mcp.Server{Run: runFree, Version: version, Hosted: o.b["hosted"]}, TrustProxy: o.b["trust-proxy"]}
	write := 30 * time.Minute // a local `on` with the mirror can take minutes
	if o.b["hosted"] {
		write = 2 * time.Minute
	}
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: write, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return 0, refuse("pick a free port, or stop what is listening on "+addr+".", err.Error())
	}
	mode := "local (this machine's files, loopback only)"
	if o.b["hosted"] {
		mode = "hosted (knowledge tools only, no file is read)"
	}
	fmt.Fprintf(c.stderr, "SOLUTION: MCP over HTTP at http://%s/mcp, %s; stop with Ctrl-C.\n", ln.Addr(), mode)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case err := <-done:
		return 0, err
	case <-sig:
		cx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := srv.Shutdown(cx); err != nil {
			return 0, err
		}
		return exitOK, nil
	}
}

func mcpConfig(c *ctx, args []string) (int, error) {
	if len(args) > 1 {
		return 0, refuse("name at most one client.", "unexpected arguments: "+strings.Join(args, " "))
	}
	clients := mcp.Clients()
	if len(args) == 1 {
		cl, ok := mcp.ClientByID(args[0])
		if !ok {
			var ids []string
			for _, x := range clients {
				ids = append(ids, x.ID)
			}
			return 0, refuse("name one of: "+strings.Join(ids, ", ")+".", "unknown client "+args[0])
		}
		clients = []mcp.Client{cl}
	}
	fmt.Fprintln(c.stdout, "SOLUTION: add Securenetes to your agent as below. Through MCP it is Free and limited "+
		"(no account, no licence, no secret in these files); the guard that stays on comes with a plan, inside "+
		"your infrastructure.")
	for _, cl := range clients {
		fmt.Fprintf(c.stdout, "\n== %s (%s)\n   where: %s\n\n%s", cl.Name, cl.ID, cl.Where, cl.Text)
	}
	return exitOK, nil
}

// mcpBundle packs a binary (by default this one) into securenetes-OS-ARCH.mcpb.
func mcpBundle(c *ctx, args []string) (int, error) {
	o, err := parse(spec{strs: map[string]string{"binary": "", "os": runtime.GOOS, "arch": runtime.GOARCH,
		"version": version, "out": "."}, usage: "securenetes mcp bundle [--binary PATH --os linux|darwin|windows " +
		"--arch amd64|arm64 --version V] [--out DIR]"}, args, nil)
	if err != nil {
		return 0, err
	}
	bin := o.str("binary")
	if bin == "" {
		if o.str("os") != runtime.GOOS || o.str("arch") != runtime.GOARCH {
			return 0, refuse("give --binary for another platform (build it with GOOS/GOARCH first).",
				"this binary is "+runtime.GOOS+"/"+runtime.GOARCH)
		}
		if bin, err = os.Executable(); err != nil {
			return 0, err
		}
	}
	body, err := os.ReadFile(bin)
	if err != nil {
		return 0, refuse("check the --binary path.", err.Error())
	}
	var zip bytes.Buffer
	if err := mcp.Bundle(&zip, body, o.str("os"), o.str("version")); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(o.str("out"), 0o755); err != nil {
		return 0, err
	}
	dest := filepath.Join(o.str("out"), "securenetes-"+o.str("os")+"-"+o.str("arch")+".mcpb")
	if err := os.WriteFile(dest, zip.Bytes(), 0o644); err != nil {
		return 0, err
	}
	fmt.Fprintf(c.stdout, "SOLUTION: open %s in Claude Desktop (double-click, or Settings > Extensions > Install "+
		"extension) to add Securenetes in one click.\n  %d KB, version %s, %s/%s\n", dest, zip.Len()>>10,
		mcp.BundleVersion(o.str("version")), o.str("os"), o.str("arch"))
	return exitOK, nil
}
