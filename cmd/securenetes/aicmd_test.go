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
