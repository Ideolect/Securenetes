package mcp

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func unzip(t *testing.T, b []byte) map[string]*zip.File {
	t.Helper()
	r, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*zip.File{}
	for _, f := range r.File {
		out[f.Name] = f
	}
	return out
}

func body(t *testing.T, f *zip.File) []byte {
	t.Helper()
	rc, err := f.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	b, _ := io.ReadAll(rc)
	return b
}

func TestBundleHoldsManifestIconAndBinary(t *testing.T) {
	var buf bytes.Buffer
	if err := Bundle(&buf, []byte("BINARY"), "linux", "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	files := unzip(t, buf.Bytes())
	if len(files) != 3 {
		t.Fatalf("files: %v", files)
	}
	bin := files["server/securenetes"]
	if bin == nil || string(body(t, bin)) != "BINARY" || bin.Mode().Perm() != 0o755 {
		t.Fatalf("binary missing or not executable: %v", bin)
	}
	if !bytes.Equal(body(t, files["icon.png"]), Icon()) {
		t.Fatal("icon.png")
	}
	var m struct {
		ManifestVersion string `json:"manifest_version"`
		Name, Version   string
		Description     string
		Author          struct{ Name string }
		Icon            string
		Server          struct {
			Type      string `json:"type"`
			Entry     string `json:"entry_point"`
			MCPConfig struct {
				Command string
				Args    []string
				Env     map[string]string
			} `json:"mcp_config"`
		}
		Tools         []struct{ Name, Description string }
		Compatibility struct{ Platforms []string }
		UserConfig    map[string]struct {
			Type      string
			Sensitive bool
		} `json:"user_config"`
	}
	if err := json.Unmarshal(body(t, files["manifest.json"]), &m); err != nil {
		t.Fatal(err)
	}
	if m.ManifestVersion != "0.3" || m.Name != "securenetes" || m.Version != "1.2.3" || m.Description == "" ||
		m.Author.Name == "" || m.Icon != "icon.png" {
		t.Fatalf("manifest: %+v", m)
	}
	if m.Server.Type != "binary" || m.Server.Entry != "server/securenetes" || m.Server.MCPConfig.Command !=
		"${__dirname}/server/securenetes" || strings.Join(m.Server.MCPConfig.Args, " ") != "mcp" {
		t.Fatalf("server: %+v", m.Server)
	}
	if m.Server.MCPConfig.Env["SECURENETES_LICENSE"] != "${user_config.license}" || !m.UserConfig["license"].Sensitive {
		t.Fatal("the licence comes from a sensitive user setting, never from the bundle")
	}
	if len(m.Tools) != len(Tools()) || strings.Join(m.Compatibility.Platforms, ",") != "linux" {
		t.Fatalf("tools %d, platforms %v", len(m.Tools), m.Compatibility.Platforms)
	}
	var again bytes.Buffer
	_ = Bundle(&again, []byte("BINARY"), "linux", "v1.2.3")
	if !bytes.Equal(buf.Bytes(), again.Bytes()) {
		t.Fatal("the same inputs must give the same bundle")
	}
}

func TestBundleForWindowsAndRefusals(t *testing.T) {
	var buf bytes.Buffer
	if err := Bundle(&buf, []byte("EXE"), "windows", "dev"); err != nil {
		t.Fatal(err)
	}
	files := unzip(t, buf.Bytes())
	var m struct {
		Version string
		Server  struct {
			Entry string `json:"entry_point"`
		}
		Compatibility struct{ Platforms []string }
	}
	_ = json.Unmarshal(body(t, files["manifest.json"]), &m)
	if files["server/securenetes.exe"] == nil || m.Server.Entry != "server/securenetes.exe" ||
		m.Compatibility.Platforms[0] != "win32" || m.Version != "0.0.0-dev" {
		t.Fatalf("windows bundle: %+v", m)
	}
	if err := Bundle(&buf, []byte("x"), "plan9", "v1"); err == nil || !strings.HasPrefix(err.Error(), "SOLUTION:") {
		t.Fatal("an unknown platform must be refused")
	}
	if err := Bundle(&buf, nil, "linux", "v1"); err == nil {
		t.Fatal("an empty binary must be refused")
	}
}

func TestBundleVersion(t *testing.T) {
	for in, want := range map[string]string{"v1.2.3": "1.2.3", "0.4.0-rc.1": "0.4.0-rc.1", "dev": "0.0.0-dev", "": "0.0.0-dev"} {
		if got := BundleVersion(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestIdentityShowsTheLogoInBothThemes(t *testing.T) {
	themes := map[string]bool{}
	for _, ic := range Icons() {
		src := ic["src"].(string)
		svg, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(src, "data:image/svg+xml;base64,"))
		if err != nil || !strings.HasPrefix(string(svg), "<svg") || ic["mimeType"] != "image/svg+xml" {
			t.Fatalf("icon %v", ic)
		}
		themes[ic["theme"].(string)] = true
	}
	if !themes["light"] || !themes["dark"] {
		t.Fatal("light and dark icons")
	}
	got := Exchange(t, &Server{Run: (&fake{}).run, Version: "v1"},
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`)
	info := got[0]["result"].(map[string]any)["serverInfo"].(map[string]any)
	if info["websiteUrl"] != Website || len(info["icons"].([]any)) != 2 {
		t.Fatalf("serverInfo: %v", info)
	}
}

// The logo the agents show is the one the repo ships.
func TestShippedLogosAreTheEmbeddedOnes(t *testing.T) {
	for p, want := range map[string][]byte{"mcp/claude-plugin/assets/icon.png": Icon(), "mcp/assets/icon.png": Icon(),
		"mcp/assets/icon-dark.png": asset("icon-dark.png"), "mcp/assets/logo.svg": asset("logo.svg"),
		"mcp/assets/logo-dark.svg": asset("logo-dark.svg")} {
		if !bytes.Equal(read(t, p), want) {
			t.Errorf("%s differs from internal/mcp/assets", p)
		}
	}
}
