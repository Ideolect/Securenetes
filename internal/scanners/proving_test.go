package scanners

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// slowProver stands in for the mirror: each proof takes d, proves every lead whose param is "hit", and records how
// many proofs attacked each app at once.
type slowProver struct {
	d     time.Duration
	mu    sync.Mutex
	now   map[string]int
	most  map[string]int
	calls atomic.Int64
}

func (s *slowProver) prove(ctx context.Context, base string, l Lead) string {
	s.calls.Add(1)
	s.mu.Lock()
	s.now[base]++
	s.most[base] = max(s.most[base], s.now[base])
	s.mu.Unlock()
	time.Sleep(s.d)
	s.mu.Lock()
	s.now[base]--
	s.mu.Unlock()
	if l.Param == "hit" {
		return "proved " + l.Kind + " on " + base
	}
	return ""
}

func newSlow(d time.Duration) *slowProver {
	return &slowProver{d: d, now: map[string]int{}, most: map[string]int{}}
}

// Four apps proved at once take about as long as one app, not four; each app's copy sees one proof at a time.
func TestProofsForDifferentAppsRunAtOnce(t *testing.T) {
	const d = 150 * time.Millisecond
	sp := newSlow(d)
	ps := newProofs(sp.prove, MaxProofs)
	apps := []string{"http://app-1:80", "http://app-2:80", "http://app-3:80", "http://app-4:80"}
	var wg sync.WaitGroup
	start := time.Now()
	for _, a := range apps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			leads := []Lead{{Kind: "sql", Path: "/a", Param: "hit"}, {Kind: "xss", Path: "/b", Param: "q"}}
			if n := ps.proveAll(context.Background(), a, a, leads); n != 1 || leads[0].Proven == "" || leads[1].Proven != "" {
				t.Errorf("%s: proved %d %+v", a, n, leads)
			}
		}()
	}
	wg.Wait()
	took := time.Since(start)
	if took > 3*d { // one app's two proofs take 2d; one after another the four would take 8d
		t.Fatalf("four apps took %s, the sum of their proofs, not about the slowest (%s)", took, 2*d)
	}
	for _, a := range apps {
		if sp.most[a] != 1 {
			t.Errorf("%s was attacked by %d proofs at once", a, sp.most[a])
		}
	}
	if hs := ps.holes(); len(hs) != 4 || hs[0].App != apps[0] || hs[3].App != apps[3] {
		t.Fatalf("holes %+v", hs)
	}
}

// The same hole, reported by several scanners at once, is proved once; the others get that proof's evidence.
func TestSameHoleIsProvedOnceUnderConcurrency(t *testing.T) {
	sp := newSlow(50 * time.Millisecond)
	ps := newProofs(sp.prove, MaxProofs)
	var wg sync.WaitGroup
	got := make([]string, 8)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			leads := []Lead{{Kind: "exec", Method: []string{"", "get", "GET"}[i%3], Path: "/run", Param: "hit"}}
			ps.proveAll(context.Background(), "http://app-1:80", "shop", leads)
			got[i] = leads[0].Proven
		}()
	}
	wg.Wait()
	if c := sp.calls.Load(); c != 1 {
		t.Fatalf("proved %d times", c)
	}
	for i, ev := range got {
		if ev == "" {
			t.Fatalf("scanner %d did not get the evidence", i)
		}
	}
	if hs := ps.holes(); len(hs) != 1 || hs[0].Name != "shop" {
		t.Fatalf("holes %+v", hs)
	}
}

// The budget holds across apps and runs; leads past it stay leads and are counted; within a run the riskiest
// kind goes first, so the budget is spent on it.
func TestProofBudgetIsSharedAndSpentRiskiestFirst(t *testing.T) {
	sp := newSlow(0)
	ps := newProofs(sp.prove, 3)
	leads := []Lead{{Kind: "redirect", Path: "/r", Param: "hit"}, {Kind: "xss", Path: "/x", Param: "hit"},
		{Kind: "exec", Path: "/e", Param: "hit"}, {Kind: "sql", Path: "/s", Param: "hit"}, {Kind: "file", Path: "/f", Param: "hit"}}
	if n := ps.proveAll(context.Background(), "http://app-1:80", "a", leads); n != 3 {
		t.Fatalf("proved %d", n)
	}
	for _, l := range leads {
		if want := l.Kind == "exec" || l.Kind == "sql" || l.Kind == "file"; (l.Proven != "") != want {
			t.Errorf("%s proven=%q", l.Kind, l.Proven)
		}
	}
	more := []Lead{{Kind: "exec", Path: "/other", Param: "hit"}}
	if n := ps.proveAll(context.Background(), "http://app-2:80", "b", more); n != 0 {
		t.Fatal("another app went past the budget")
	}
	if ps.over.Load() != 3 || sp.calls.Load() != 3 {
		t.Fatalf("over %d calls %d", ps.over.Load(), sp.calls.Load())
	}
	if hs := ps.holes(); len(hs) != 3 || hs[0].Lead.Kind != "exec" || hs[1].Lead.Kind != "sql" || hs[2].Lead.Kind != "file" {
		t.Fatalf("holes %+v", hs)
	}
}

// A check that ran out of time leaves the rest as leads, and a run waiting on another's proof does not hang.
func TestProofsStopWithTheCheck(t *testing.T) {
	block := make(chan struct{})
	ps := newProofs(func(ctx context.Context, base string, l Lead) string {
		select {
		case <-block:
		case <-ctx.Done():
		}
		return ""
	}, MaxProofs)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ { // one proves, one waits on it, one waits for the app's lane
		wg.Add(1)
		go func() {
			defer wg.Done()
			path := "/same"
			if i == 2 {
				path = "/other"
			}
			ps.proveAll(ctx, "http://app-1:80", "a", []Lead{{Kind: "sql", Path: path, Param: "p"}})
		}()
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		close(block)
		t.Fatal("proofs did not stop with the check")
	}
	if n := ps.proveAll(ctx, "http://app-1:80", "a", []Lead{{Kind: "xss", Path: "/late", Param: "q"}}); n != 0 {
		t.Fatal("proved after the check ended")
	}
}
