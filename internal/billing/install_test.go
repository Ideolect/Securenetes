package billing

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The installer is served as text, downloads the release binary for this machine, refuses a wrong checksum and
// installs a right one. Downloads go through a stand-in curl that serves files from a folder.
func TestInstallScript(t *testing.T) {
	e := setup(t)
	h, err := Handler(e.svc, strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") || string(body) != string(installScript) {
		t.Fatalf("install.sh: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the installer is for Linux and macOS")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	if out, err := exec.Command("sh", "-n", "install.sh").CombinedOutput(); err != nil {
		t.Fatalf("syntax: %v %s", err, out)
	}
	arch := map[string]string{"amd64": "amd64", "arm64": "arm64"}[runtime.GOARCH]
	if arch == "" {
		t.Skip("no release binary for " + runtime.GOARCH)
	}
	asset := "securenetes-" + runtime.GOOS + "-" + arch
	dir := t.TempDir()
	files, shim, bin := filepath.Join(dir, "release"), filepath.Join(dir, "shim"), filepath.Join(dir, "bin")
	for _, d := range []string{files, shim} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	payload := []byte("#!/bin/sh\necho securenetes-test\n")
	if err := os.WriteFile(filepath.Join(files, asset), payload, 0o644); err != nil {
		t.Fatal(err)
	}
	// stand-in curl: copy the URL's last path part from the release folder to the -o file
	curl := "#!/bin/sh\nout=''\nwhile [ $# -gt 0 ]; do case \"$1\" in -o) out=$2; shift 2 ;; *) url=$1; shift ;; esac; done\n" +
		"cp \"" + files + "/${url##*/}\" \"$out\"\n"
	if err := os.WriteFile(filepath.Join(shim, "curl"), []byte(curl), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(sums string) (string, error) {
		if err := os.WriteFile(filepath.Join(files, "SHA256SUMS"), []byte(sums), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "install.sh")
		cmd.Env = append(os.Environ(), "PATH="+shim+string(os.PathListSeparator)+os.Getenv("PATH"), "SECURENETES_BIN_DIR="+bin)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run(strings.Repeat("0", 64) + "  " + asset + "\n"); err == nil || !strings.Contains(out, "checksum mismatch") {
		t.Fatalf("a wrong checksum must stop the install: %v %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(bin, "securenetes")); err == nil {
		t.Fatal("a file with a wrong checksum was installed")
	}
	sum := sha256.Sum256(payload)
	out, err := run(hex.EncodeToString(sum[:]) + " *" + asset + "\nffff  securenetes-other\n")
	if err != nil || !strings.Contains(out, "SHA-256 checked") {
		t.Fatalf("install: %v %s", err, out)
	}
	got, err := exec.Command(filepath.Join(bin, "securenetes")).Output()
	if err != nil || strings.TrimSpace(string(got)) != "securenetes-test" {
		t.Fatalf("installed binary: %v %q", err, got)
	}
}
