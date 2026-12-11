package scanners

import (
	"context"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/mzpworkspace/securenetes/internal/exploited"
)

// MaxProofs is the proof budget of one check: the most leads it tries to prove, across every app and round.
const MaxProofs = 100

// proofs is the one record of what the mirror proved in one check. Proofs for different apps run at the same
// time; each app has one lane, so its mirror copy is attacked by one proof at a time and two proofs never change
// the same rows at once. The same hole (kind, method, app, path, parameter) is proved once, whichever scanner
// reported it and however many ask at once: the others wait for that one proof. The check proves at most budget
// holes; leads past it stay leads, and the check says how many.
type proofs struct {
	prove  func(ctx context.Context, base string, l Lead) string
	budget int

	mu    sync.Mutex
	tried map[string]*proof
	lanes map[string]chan struct{} // one per app, holding one token while a proof attacks it
	over  atomic.Int64             // leads left unproved because the budget was used up
}

type proof struct {
	done chan struct{} // closed once hole holds the outcome
	hole Hole
}

func newProofs(prove func(context.Context, string, Lead) string, budget int) *proofs {
	return &proofs{prove: prove, budget: budget, tried: map[string]*proof{}, lanes: map[string]chan struct{}{}}
}

// proveAll asks about every provable lead of one web run, the riskiest first, and marks the ones proved. It is
// safe to call from many runs at once.
func (ps *proofs) proveAll(ctx context.Context, base, name string, leads []Lead) int {
	n := 0
	for _, i := range byAttackers(leads) {
		l := &leads[i]
		if l.Kind == "" {
			continue
		}
		if ev := ps.one(ctx, base, name, *l); ev != "" {
			l.Proven = ev
			n++
		}
	}
	return n
}

// one returns the evidence for one lead: from the proof another run already made or is making, or from a new one.
func (ps *proofs) one(ctx context.Context, base, name string, l Lead) string {
	k := strings.Join([]string{l.Kind, replayMethod(l.Method), base, l.Path, l.Param}, "\x00")
	ps.mu.Lock()
	if e, ok := ps.tried[k]; ok {
		ps.mu.Unlock()
		select { // never while holding a lane: the proof being waited for may need it
		case <-e.done:
			return e.hole.Evidence
		case <-ctx.Done():
			return ""
		}
	}
	if ctx.Err() != nil {
		ps.mu.Unlock()
		return ""
	}
	if len(ps.tried) >= ps.budget {
		ps.mu.Unlock()
		ps.over.Add(1)
		return ""
	}
	e := &proof{done: make(chan struct{}), hole: Hole{App: base, Name: name, Lead: l}}
	ps.tried[k] = e
	lane, ok := ps.lanes[base]
	if !ok {
		lane = make(chan struct{}, 1)
		ps.lanes[base] = lane
	}
	ps.mu.Unlock()
	defer close(e.done)
	select {
	case lane <- struct{}{}:
	case <-ctx.Done():
		return ""
	}
	e.hole.Evidence = ps.prove(ctx, base, l)
	<-lane
	return e.hole.Evidence
}

// holes returns every proved hole once, the riskiest first, then by app and place, so a report reads the same
// whichever app's proof finished first. Call it once every run is done.
func (ps *proofs) holes() []Hole {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	var hs []Hole
	for _, e := range ps.tried {
		select {
		case <-e.done:
			if e.hole.Evidence != "" {
				hs = append(hs, e.hole)
			}
		default: // still running: no run is, once the check is done
		}
	}
	sort.Slice(hs, func(i, j int) bool {
		a, b := hs[i], hs[j]
		if ra, rb := kindRisk[a.Lead.Kind], kindRisk[b.Lead.Kind]; ra != rb {
			return ra > rb
		}
		for _, p := range [][2]string{{a.App, b.App}, {a.Lead.Path, b.Lead.Path}, {a.Lead.Param, b.Lead.Param},
			{a.Lead.Kind, b.Lead.Kind}, {replayMethod(a.Lead.Method), replayMethod(b.Lead.Method)}} {
			if p[0] != p[1] {
				return p[0] < p[1]
			}
		}
		return false
	})
	return hs
}

// kindRisk ranks what a proved hole gives an attacker: running commands, then the database, then files, then the
// user's browser, then a redirect.
var kindRisk = map[string]int{"exec": 5, "sql": 4, "file": 3, "xss": 2, "redirect": 1}

// byAttackers returns the leads' positions, riskiest first: those whose CVE is exploited in the wild (CISA KEV) or
// likely to be (FIRST EPSS), then by what the hole would give an attacker, the scanner's own order otherwise. The
// leads themselves keep their order.
func byAttackers(leads []Lead) []int {
	idx := make([]int, len(leads))
	marks := make([]exploited.Mark, len(leads))
	for i, l := range leads {
		idx[i] = i
		marks[i], _ = exploited.Best(l.ID, l.Name) // ok=false leaves the zero mark
	}
	sort.SliceStable(idx, func(a, b int) bool {
		ma, mb := marks[idx[a]], marks[idx[b]]
		if ma.Above(mb) {
			return true
		}
		if mb.Above(ma) {
			return false
		}
		return kindRisk[leads[idx[a]].Kind] > kindRisk[leads[idx[b]].Kind]
	})
	return idx
}
