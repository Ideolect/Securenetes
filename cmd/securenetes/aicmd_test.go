package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/aikey"
)

// A model is connected once and every command finds it: the key is saved for this user only, never printed, and a
// variable set for one run wins over it.
func TestAIConnectOnceEveryCommandFindsIt(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, s := range aikey.Services {
		t.Setenv(s.Env, "")
	}
	t.Setenv("AWS_BEARER_TOKEN_BEDROCK", "")
	t.Setenv("SECURENETES_API_KEY", "")
	key := "sk-ant-" + strings.Repeat("a", 40) + "WXYZ"
	old := stdin
	defer func() { stdin = old }()
	stdin = strings.NewReader(key + "\n")
	var out, errb bytes.Buffer
	if code := run([]string{"ai", "connect", "claude"}, &out, &errb); code != 0 {
		t.Fatalf("connect: %d %s %s", code, out.String(), errb.String())
	}
	if strings.Contains(out.String()+errb.String(), strings.Repeat("a", 40)) {
		t.Fatal("the key was printed")
	}
	if !strings.Contains(out.String(), "…WXYZ") || !strings.Contains(out.String(), "the hunters think with Anthropic claude-opus-5-5") {
		t.Fatalf("status: %s", out.String())
	}
	st, err := os.Stat(aikey.Path())
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", st, err)
	}
	// a fresh command: nothing set, the saved key is found
	t.Setenv("ANTHROPIC_API_KEY", "")
	out.Reset()
	if code := run([]string{"ai", "status"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "Anthropic claude-opus-5-5") {
		t.Fatalf("status after: %d %s", code, out.String())
	}
	// ChatGPT is next when Claude is gone; a wrong key is refused and nothing is saved
	stdin = strings.NewReader("not a key\n")
	errb.Reset()
	if code := run([]string{"ai", "connect", "chatgpt"}, &out, &errb); code == 0 || !strings.Contains(errb.String(), "platform.openai.com") {
		t.Fatalf("bad key: %d %s", code, errb.String())
	}
	stdin = strings.NewReader(key + "\n")
	errb.Reset()
	if code := run([]string{"ai", "connect", "chatgpt"}, &out, &errb); code == 0 || !strings.Contains(errb.String(), "that is a Claude key") {
		t.Fatalf("a Claude key for ChatGPT: %d %s", code, errb.String())
	}
	if code := run([]string{"ai", "disconnect", "claude"}, &out, &errb); code != 0 {
		t.Fatal(errb.String())
	}
	t.Setenv("ANTHROPIC_API_KEY", "")
	stdin = strings.NewReader("sk-proj-" + strings.Repeat("b", 40) + "\n")
	out.Reset()
	if code := run([]string{"ai", "connect", "chatgpt"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "OpenAI gpt-5.5") {
		t.Fatalf("chatgpt: %d %s %s", code, out.String(), errb.String())
	}
	// a variable for this one run wins over the saved key
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("DEEPSEEK_API_KEY", "sk-"+strings.Repeat("c", 30))
	t.Setenv("SN_AGENT_MODEL", "")
	out.Reset()
	run([]string{"ai", "status"}, &out, &errb)
	if !strings.Contains(out.String(), "DeepSeek") || !strings.Contains(out.String(), "the hunters think with OpenAI gpt-5.5") {
		t.Fatalf("order: %s", out.String())
	}
	if code := run([]string{"ai", "connect", "grok"}, &out, &errb); code == 0 {
		t.Fatal("an unknown service was accepted")
	}
}

// fakeApp puts a stand-in for Claude Code or Codex on PATH that records its arguments; `mcp get`/`mcp list` find
// Securenetes only after `mcp add`.
func fakeApp(t *testing.T, bin string) (dir, log string) {
	t.Helper()
	dir = t.TempDir()
	log = dir + "/args.log"
	script := "#!/bin/sh\nPATH=/usr/bin:/bin\necho \"$*\" >> " + log + "\n" +
		"case \"$1 $2\" in\n" +
		"  'mcp add') touch " + dir + "/added ;;\n" +
		"  'mcp remove') rm -f " + dir + "/added ;;\n" +
		"  'mcp get') [ -f " + dir + "/added ] || exit 1 ;;\n" +
		"  'mcp list') [ -f " + dir + "/added ] && echo 'securenetes  /x/securenetes mcp' ;;\n" +
		"esac\nexit 0\n"
	if err := os.WriteFile(dir+"/"+bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, log
}

func menuEnv(t *testing.T, path string) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, s := range aikey.Services {
		t.Setenv(s.Env, "")
	}
	t.Setenv("AWS_BEARER_TOKEN_BEDROCK", "")
	t.Setenv("SECURENETES_API_KEY", "")
	t.Setenv("PATH", path)
	oldIn, oldTerm, oldOpen := stdin, isTerminal, openApp
	t.Cleanup(func() { stdin, isTerminal, openApp = oldIn, oldTerm, oldOpen })
	isTerminal = func() bool { return true }
}

func runAI(t *testing.T, in string, args ...string) (int, string, string) {
	t.Helper()
	stdin = strings.NewReader(in)
	var out, errb bytes.Buffer
	code := run(append([]string{"ai"}, args...), &out, &errb)
	return code, out.String(), errb.String()
}

// `ai connect` asks like any terminal tool: which AI (Claude first, recommended), then how. A subscription is signed
// in only inside its maker's app, so option 1 adds Securenetes to Claude Code and hands over to its own sign-in;
// Securenetes never asks for or keeps that sign-in.
func TestAIConnectMenuSubscriptionJoinsClaudeCode(t *testing.T) {
	dir, log := fakeApp(t, "claude")
	menuEnv(t, dir)
	var opened []string
	openApp = func(bin string) error { opened = append(opened, bin); return nil }

	code, out, errs := runAI(t, "1\n1\n\n", "connect")
	if code != 0 {
		t.Fatalf("connect: %d %s %s", code, out, errs)
	}
	for _, want := range []string{"1. Claude (Opus 5.5)  recommended", "Which AI", "How do you want to connect Claude",
		"Claude subscription (Pro, Max, Ultra, Team or Enterprise)", "Claude (Anthropic) API key", "Securenetes AI", "Open Claude Code now?"} {
		if !strings.Contains(errs, want) {
			t.Fatalf("menu lacks %q:\n%s", want, errs)
		}
	}
	if !strings.Contains(out, "Securenetes added to Claude Code") || !strings.Contains(out, "never sees or keeps it") ||
		!strings.Contains(out, "Free and limited") {
		t.Fatalf("out: %s", out)
	}
	b, _ := os.ReadFile(log)
	self, _ := os.Executable()
	if !strings.Contains(string(b), "mcp add --scope user --transport stdio securenetes -- ") ||
		!strings.Contains(string(b), " mcp\n") || !strings.Contains(string(b), self[strings.LastIndex(self, "/"):]) {
		t.Fatalf("claude was called with: %s", b)
	}
	if len(opened) != 1 || opened[0] != dir+"/claude" {
		t.Fatalf("Claude Code was not opened for its sign-in: %v", opened)
	}
	if exists(aikey.Path()) {
		t.Fatal("a subscription connection saved something")
	}
	// again: already there, nothing added twice; "n" keeps Claude Code closed
	code, out, _ = runAI(t, "1\nn\n", "connect", "claude")
	if code != 0 || !strings.Contains(out, "already in Claude Code") || strings.Count(mustRead(t, log), "mcp add") != 1 || len(opened) != 1 {
		t.Fatalf("second connect: %d %s %s", code, out, mustRead(t, log))
	}
	if _, out, _ = runAI(t, "", "status"); !lineHas(out, "Claude Code", "Securenetes added: sign in there") ||
		!lineHas(out, "Codex", "not installed") {
		t.Fatalf("status: %s", out)
	}
	if code, out, _ = runAI(t, "", "disconnect", "claude-code"); code != 0 || !strings.Contains(mustRead(t, log), "mcp remove securenetes --scope user") {
		t.Fatalf("disconnect: %d %s", code, out)
	}
}

func lineHas(out, head, want string) bool {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), head) && strings.Contains(l, want) {
			return true
		}
	}
	return false
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The other choices: an API key (saved, used by the hunters), Securenetes AI (the company key), a wrong number asked
// again, no app installed said plainly, and a script that pipes a key keeps working without any menu.
func TestAIConnectMenuOtherChoices(t *testing.T) {
	menuEnv(t, t.TempDir())
	key := "sk-ant-" + strings.Repeat("k", 40)
	code, out, errs := runAI(t, "9\n1\n2\n"+key+"\n", "connect")
	if code != 0 || !strings.Contains(errs, "Type a number from 1 to 5") || !strings.Contains(out, "the hunters think with Anthropic claude-opus-5-5") {
		t.Fatalf("key: %d %s %s", code, out, errs)
	}
	if code, _, errs = runAI(t, "5\nnot-a-key\n", "connect"); code != exitNotEntitled || !strings.Contains(errs, "company key") ||
		!strings.Contains(errs, "snk_") {
		t.Fatalf("plan: %d %s", code, errs)
	}
	if code, _, errs = runAI(t, "1\n", "connect", "chatgpt"); code != exitFailOn || !strings.Contains(errs, "install Codex") ||
		!strings.Contains(errs, "learn.chatgpt.com/docs/codex/cli") {
		t.Fatalf("no codex: %d %s", code, errs)
	}
	if code, _, errs = runAI(t, "", "connect", "gemini", "--with", "subscription"); code == 0 || !strings.Contains(errs, "API key") {
		t.Fatalf("gemini subscription: %d %s", code, errs)
	}
	if code, _, _ = runAI(t, "x\ny\nz\n", "connect"); code == 0 {
		t.Fatal("three wrong answers were accepted")
	}
	isTerminal = func() bool { return false }
	if code, _, _ = runAI(t, "", "connect"); code == 0 {
		t.Fatal("no name and no terminal was accepted")
	}
	if code, out, _ = runAI(t, "sk-proj-"+strings.Repeat("p", 40)+"\n", "connect", "chatgpt"); code != 0 || !strings.Contains(out, "ChatGPT (OpenAI) connected") {
		t.Fatalf("piped key: %d %s", code, out)
	}
}
