package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/mzpworkspace/securenetes/go/internal/k8s"
	"github.com/mzpworkspace/securenetes/go/internal/license"
	"github.com/mzpworkspace/securenetes/go/internal/rules"
)

func businessLicence(t *testing.T) string {
	raw, err := os.ReadFile("../../testdata/license.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Kid, Pub, Business string }
	_ = json.Unmarshal(raw, &f)
	old := license.PublicKeys
	license.PublicKeys = map[string]string{f.Kid: f.Pub}
	t.Cleanup(func() { license.PublicKeys = old })
	return f.Business
}

func runOn(t *testing.T, args ...string) onResult {
	t.Helper()
	var out bytes.Buffer
	run(append([]string{"on", "--json"}, args...), &out, io.Discard)
	var r onResult
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	return r
}

func status(r onResult) map[string]string {
	m := map[string]string{}
	for _, s := range r.Stages {
		m[s.Name] = s.Status
	}
	return m
}

func TestFreeStopsAtHealWithUpgrade(t *testing.T) {
	t.Setenv("SECURENETES_LICENSE", "")
	t.Setenv("SECURENETES_LICENSE_FILE", "/nonexistent/sn")
	r := runOn(t, "--out", t.TempDir(), "../../../engine/examples/vulnerable")
	if st := status(r); st["scan"] != "done" || st["heal"] != "plan" || r.Plan != "free" {
		t.Fatalf("got %+v", r.Stages)
	}
}

func TestPaidHealsACopyLocksAndLeavesOriginals(t *testing.T) {
	tok := businessLicence(t)
	src := "../../../engine/examples/vulnerable/app.yaml"
	before, _ := os.ReadFile(src)
	out := t.TempDir()
	r := runOn(t, "--license", tok, "--out", out, "../../../engine/examples/vulnerable")
	st := status(r)
	if st["heal"] != "done" || st["lock"] != "done" || st["apply"] != "skipped" || r.Plan != "business" {
		t.Fatalf("got %+v", r.Stages)
	}
	for _, s := range r.Stages {
		if s.Name == "heal" && !bytes.Contains([]byte(s.Summary), []byte("healed 52 holes")) {
			t.Errorf("heal must close the same 52 holes as the Python engine: %s", s.Summary)
		}
	}
	after, _ := os.ReadFile(src)
	if !bytes.Equal(before, after) {
		t.Fatal("originals must not change without a passed mirror")
	}
	// the healed copy really has fewer holes, and no auto-fixable one is left
	healed := rules.Scan(k8s.Load([]string{filepath.Join(out, "kubernetes")}, io.Discard), nil)
	orig := rules.Scan(k8s.Load([]string{"../../../engine/examples/vulnerable"}, io.Discard), nil)
	if len(healed) >= len(orig) {
		t.Fatalf("healed copy %d holes, original %d", len(healed), len(orig))
	}
	for _, f := range healed {
		if f.Fixable {
			t.Errorf("auto-fixable hole left in the healed copy: %s %s", f.RuleID, f.Resource)
		}
	}
	var lock struct {
		Locked []string `json:"locked_rules"`
	}
	raw, _ := os.ReadFile(filepath.Join(out, ".securenetes-lock.json"))
	_ = json.Unmarshal(raw, &lock)
	if len(lock.Locked) == 0 {
		t.Fatal("closed rules must be locked")
	}
}

func TestPacksAutoSelect(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, ".github", "workflows"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, ".github", "workflows", "ci.yml"), []byte("on: push\njobs: {}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "main.tf"), []byte(`resource "aws_s3_bucket" "b" {}`), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{}`), 0o644)
	r := runOn(t, "--out", t.TempDir(), dir)
	for _, want := range []string{"cicd", "cloud", "deps"} {
		if r.Packs[want] == nil {
			t.Errorf("pack %s should be selected", want)
		}
	}
	if r.Packs["kubernetes"] != nil {
		t.Error("kubernetes must not be selected without manifests")
	}
	if r.Packs["cloud"]["collector"] == nil {
		t.Error("cloud must say which collector it needs")
	}
}
