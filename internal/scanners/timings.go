package scanners

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Timings is how long each scanner took on this machine, learned from its own past checks (a moving average, newest
// counting most). A check plans with them in place of the catalog's estimates, and with several scanners at once it
// starts the longest first, so the check ends sooner and fewer scanners are left out of the time budget.
type Timings map[string]time.Duration

// timingsFile is where they are kept, beside the scanner assets.
const timingsFile = "timings.json"

// timingWeight is how much the newest run counts (the rest is what was learned before).
const timingWeight = 0.3

// LoadTimings reads what earlier checks learned; nothing kept (or no cache folder) is no timings. A file that
// cannot be read as timings is an error, so the caller can say so instead of quietly planning without them.
func LoadTimings(cache string) (Timings, error) {
	t := Timings{}
	if cache == "" {
		return t, nil
	}
	b, err := os.ReadFile(filepath.Join(cache, timingsFile))
	if os.IsNotExist(err) {
		return t, nil
	}
	if err != nil {
		return t, err
	}
	var raw map[string]int64
	if err := json.Unmarshal(b, &raw); err != nil {
		return Timings{}, fmt.Errorf("%s: %w", timingsFile, err)
	}
	for k, ns := range raw {
		if ns > 0 && nameRe.MatchString(k) {
			t[k] = time.Duration(ns)
		}
	}
	return t, nil
}

// Expect is how long a run of s should take here: what was learned, kept between a second and the scanner's own
// limit, or the catalog's estimate when this machine has not run it yet.
func (t Timings) Expect(s *Scanner) time.Duration {
	d, ok := t[s.Name]
	if !ok {
		return s.estimate
	}
	return min(max(d, time.Second), s.timeout)
}

// learn folds one check's finished first-round runs into the timings (later rounds attack only what is new, so
// they would teach a time that is too short). Only scanners still in the catalog are kept.
func (t Timings) learn(c *Catalog, runs []Run) {
	known := map[string]bool{}
	for _, s := range c.Scanners {
		known[s.Name] = true
	}
	for k := range t {
		if !known[k] {
			delete(t, k)
		}
	}
	for _, r := range runs {
		if r.Status != "done" || r.Round != 1 || r.Took <= 0 || !known[r.Scanner] {
			continue
		}
		old, ok := t[r.Scanner]
		if !ok {
			t[r.Scanner] = r.Took
			continue
		}
		t[r.Scanner] = time.Duration(float64(old)*(1-timingWeight) + float64(r.Took)*timingWeight)
	}
}

// save writes the timings in one rename, so a check that stops half way never leaves a broken file.
func (t Timings) save(cache string) error {
	if cache == "" {
		return nil
	}
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return err
	}
	raw := make(map[string]int64, len(t))
	for k, d := range t {
		raw[k] = int64(d)
	}
	b, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(cache, ".timings-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(cache, timingsFile)); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// startOrder is the order the workers take a phase's jobs in: with one worker the catalog's order; with more, core
// scanners before the daily pool (as one after another would), and in each the longest expected first. Results
// still come back in the catalog's order.
func startOrder(js []Job, t Timings, workers int) []int {
	idx := make([]int, len(js))
	for i := range idx {
		idx[i] = i
	}
	if workers <= 1 {
		return idx
	}
	sort.SliceStable(idx, func(a, b int) bool {
		sa, sb := js[idx[a]].Scanner, js[idx[b]].Scanner
		if sa.Rotate != sb.Rotate {
			return !sa.Rotate
		}
		return t.Expect(sa) > t.Expect(sb)
	})
	return idx
}

// syncWriter lets runs at once share one log.
type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}
