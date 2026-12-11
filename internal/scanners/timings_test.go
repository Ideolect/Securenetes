package scanners

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTimingsLearnKeepAndExpect(t *testing.T) {
	a, b := good(), good()
	b.Name, b.Rule = "other", "SCN902"
	c, err := build([]*Scanner{a, b})
	if err != nil {
		t.Fatal(err)
	}
	tm := Timings{"gone": time.Minute} // a scanner no longer in the catalog is forgotten
	tm.learn(c, []Run{
		{Scanner: "xs", Status: "done", Round: 1, Took: 100 * time.Second},
		{Scanner: "xs", Status: "done", Round: 1, Took: 50 * time.Second},
		{Scanner: "other", Status: "failed", Round: 1, Took: time.Second},   // a failure teaches nothing
		{Scanner: "other", Status: "done", Round: 2, Took: 2 * time.Second}, // nor a later, smaller round
	})
	if len(tm) != 1 || tm["xs"] != 85*time.Second {
		t.Fatalf("learned %v", tm)
	}
	if got := tm.Expect(a); got != 85*time.Second {
		t.Fatalf("expect %s", got)
	}
	if got := tm.Expect(b); got != b.estimate { // never run here: the catalog's estimate
		t.Fatalf("expect unknown %s", got)
	}
	tm["xs"] = time.Hour // never past the scanner's own limit
	if got := tm.Expect(a); got != a.timeout {
		t.Fatalf("expect capped %s", got)
	}
	var none Timings
	if none.Expect(a) != a.estimate {
		t.Fatal("nil timings")
	}

	cache := t.TempDir()
	if err := tm.save(cache); err != nil {
		t.Fatal(err)
	}
	back, err := LoadTimings(cache)
	if err != nil || back["xs"] != time.Hour {
		t.Fatalf("round trip %v %v", back, err)
	}
	if ents, _ := os.ReadDir(cache); len(ents) != 1 {
		t.Fatalf("save left %v", ents)
	}
	if err := os.WriteFile(filepath.Join(cache, timingsFile), []byte("{broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTimings(cache); err == nil {
		t.Fatal("a broken file read as timings")
	}
	if got, err := LoadTimings(t.TempDir()); err != nil || len(got) != 0 {
		t.Fatalf("nothing kept: %v %v", got, err)
	}
}

func TestStartOrderPutsCoreFirstThenTheLongest(t *testing.T) {
	mk := func(name string, rotate bool) Job {
		s := good()
		s.Name, s.Rotate = name, rotate
		s.estimate, s.timeout = time.Minute, time.Hour
		return Job{Scanner: s}
	}
	js := []Job{mk("core-short", false), mk("core-long", false), mk("pool-short", true), mk("pool-long", true)}
	tm := Timings{"core-short": time.Minute, "core-long": 9 * time.Minute, "pool-short": time.Minute, "pool-long": 30 * time.Minute}
	got := startOrder(js, tm, 4)
	var names []string
	for _, i := range got {
		names = append(names, js[i].Scanner.Name)
	}
	if strings.Join(names, " ") != "core-long core-short pool-long pool-short" {
		t.Fatalf("order %v", names)
	}
	if got := startOrder(js, tm, 1); got[0] != 0 || got[1] != 1 || got[2] != 2 || got[3] != 3 {
		t.Fatalf("one at a time keeps the catalog's order: %v", got)
	}
}

func TestExecutePlansWithLearnedTimesAndKeepsThem(t *testing.T) {
	dir := t.TempDir()
	docker := fakeDocker(t, dir)
	fast, slow := good(), good()
	slow.Name, slow.Rule, slow.Estimate, slow.Timeout = "slow", "SCN902", "1m", "15m"
	c, err := build([]*Scanner{fast, slow})
	if err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	// this machine learned that slow takes its whole 15 minutes: after fast, it no longer fits the 15-minute budget
	if err := (Timings{"slow": 15 * time.Minute, "xs": time.Minute}).save(cache); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	p := Plan{Mode: Normal, Src: []string{t.TempDir()}, Docker: docker, Work: t.TempDir(), Cache: cache, Log: &log}
	if _, est := (&Catalog{Scanners: c.Scanners}).Jobs(p); est != 2*time.Minute {
		t.Fatalf("plain estimate %s", est) // Jobs alone (as the CLI's plan) still reads the catalog
	}
	res, err := c.Execute(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if res.Estimate != 15*time.Minute {
		t.Fatalf("estimate %s", res.Estimate)
	}
	if res.Runs[0].Status != "done" || res.Runs[1].Status != "skipped" || !strings.Contains(res.Runs[1].Note, "needs about 15m0s") {
		t.Fatalf("runs %+v", res.Runs)
	}
	back, err := LoadTimings(cache)
	if err != nil {
		t.Fatal(err)
	}
	if back["slow"] != 15*time.Minute || back["xs"] >= time.Minute { // xs ran in well under a minute
		t.Fatalf("kept %v", back)
	}
	// a broken file is said, and replaced after the check
	if err := os.WriteFile(filepath.Join(cache, timingsFile), []byte("nope"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Execute(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "planning with the catalog's estimates") {
		t.Fatalf("log: %s", log.String())
	}
	if _, err := LoadTimings(cache); err != nil {
		t.Fatalf("not replaced: %v", err)
	}
}
