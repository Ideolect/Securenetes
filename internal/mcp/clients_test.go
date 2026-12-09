package mcp

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func read(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile("../../" + p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Every file the MCP group ships starts the same server, so no agent gets a different Securenetes.
func TestShippedFilesStartTheSameServer(t *testing.T) {
	same := map[string]string{"mcp/cursor/mcp.json": CursorJSON(), "mcp/vscode/mcp.json": VSCodeJSON(),
		"mcp/claude-plugin/.mcp.json": MCPServers()}
	for p, want := range same {
		if got := string(read(t, p)); got != want {
			t.Errorf("%s is out of date; it must be exactly what `securenetes mcp config` prints:\n%s", p, want)
		}
	}
	var gem struct {
		Name       string                    `json:"name"`
		Version    string                    `json:"version"`
		MCPServers map[string]map[string]any `json:"mcpServers"`
	}
	if err := json.Unmarshal(read(t, "gemini-extension.json"), &gem); err != nil || gem.Name != "securenetes" || gem.Version == "" {
		t.Fatalf("gemini-extension.json: %v %+v", err, gem)
	}
	b, _ := json.Marshal(gem.MCPServers["securenetes"])
	c, _ := json.Marshal(server(nil)) // a map: keys in sorted order, like the files
	if string(b) != string(c) {
		t.Errorf("gemini-extension.json starts %s, want %s", b, c)
	}
}

func TestClaudePluginAndMarketplaceFitTogether(t *testing.T) {
	var plugin struct{ Name, Version, Description string }
	if err := json.Unmarshal(read(t, "mcp/claude-plugin/.claude-plugin/plugin.json"), &plugin); err != nil ||
		plugin.Name != "securenetes" || plugin.Version == "" || plugin.Description == "" {
		t.Fatalf("plugin.json: %v %+v", err, plugin)
	}
	var market struct {
		Name    string
		Owner   struct{ Name string }
		Plugins []struct{ Name, Source string }
	}
	if err := json.Unmarshal(read(t, ".claude-plugin/marketplace.json"), &market); err != nil || market.Owner.Name == "" ||
		len(market.Plugins) != 1 || market.Plugins[0].Name != plugin.Name || market.Plugins[0].Source != "./mcp/claude-plugin" {
		t.Fatalf("marketplace.json: %v %+v", err, market)
	}
	skill := string(read(t, "mcp/claude-plugin/skills/securenetes/SKILL.md"))
	if !strings.HasPrefix(skill, "---\nname: securenetes\ndescription: ") || !strings.Contains(skill, "SOLUTION") {
		t.Fatal("the skill needs its front matter and the SOLUTION-first rule")
	}
	for _, x := range Tools() {
		if !strings.Contains(skill, x.Name) {
			t.Errorf("the skill does not mention %s", x.Name)
		}
	}
}

func TestCursorLinkCarriesTheServer(t *testing.T) {
	l := CursorLink()
	cfg := l[strings.Index(l, "config=")+len("config="):]
	b, err := base64.StdEncoding.DecodeString(cfg)
	c, _ := json.Marshal(server(nil)) // a map: keys in sorted order, like the files
	if err != nil || string(b) != string(c) || !strings.HasPrefix(l, "cursor://anysphere.cursor-deeplink/mcp/install?name=securenetes&") {
		t.Fatalf("%s -> %s", l, b)
	}
}

func TestEveryClientHasAWayIn(t *testing.T) {
	for _, id := range []string{"claude-code", "claude-desktop", "cursor", "gemini", "vscode", "codex", "windsurf", "other"} {
		c, ok := ClientByID(id)
		if !ok || c.Where == "" || !strings.Contains(c.Text, "securenetes") {
			t.Errorf("client %s: %+v", id, c)
		}
	}
}

// Every agent hears the same order: the duplicate first, attack and test only there, then the real system healed.
func TestEveryDescriptionSaysDuplicateTestThenRealHeal(t *testing.T) {
	core := strings.TrimSuffix(Pitch, ".")
	for _, p := range []string{".claude-plugin/marketplace.json", "gemini-extension.json", "mcp/claude-plugin/.claude-plugin/plugin.json"} {
		if !strings.Contains(string(read(t, p)), core) {
			t.Errorf("%s must say: %s", p, Pitch)
		}
	}
	for _, w := range []string{"duplicate (mirror)", "attacks and tests the heal only on the duplicate", "heals the real system"} {
		if !strings.Contains(Pitch, w) {
			t.Errorf("the pitch lost %q", w)
		}
	}
	m, _ := Manifest("linux", "v1")
	if m["description"] != Pitch {
		t.Error("the Claude Desktop bundle must use the pitch")
	}
	for _, tool := range Tools() {
		if (tool.Name == "securenetes_on" || tool.Name == "securenetes_prove") &&
			(!strings.Contains(tool.Description, "duplicate") || !strings.Contains(tool.Description, "real system")) {
			t.Errorf("%s must say duplicate and real system", tool.Name)
		}
	}
}
