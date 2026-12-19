package purple

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

type fakeRunner struct {
	exit map[string]int
	out  map[string]string
	fail map[string]error
	ran  []string
}

func (f *fakeRunner) Exec(_ context.Context, container string, tty bool, argv []string) (int, string, error) {
	k := strings.Join(argv, " ")
	f.ran = append(f.ran, container+"|"+k)
	return f.exit[k], f.out[k], f.fail[k]
}

type fakeDetector struct {
	alerts []Alert
	calls  int
	err    error
}

func (f *fakeDetector) Alerts(_ context.Context, since time.Time) ([]Alert, error) {
	f.calls++
	var out []Alert
	for _, a := range f.alerts {
		if !a.Time.Before(since) {
			out = append(out, a)
		}
	}
	return out, f.err
}

func key(e Emulation) string { return strings.Join(e.Run, " ") }

// Every verdict comes from what really happened: the engine's alert for that rule and that container, a refusal
// in the command's own output, or a tool the image lacks. Nothing else counts.
func TestVerdictsComeFromEvidenceOnly(t *testing.T) {
	now := time.Now()
	r := &fakeRunner{exit: map[string]int{}, out: map[string]string{}, fail: map[string]error{}}
	shadow, keys, aws, wipe, shred, shell := Defaults[0], Defaults[1], Defaults[2], Defaults[3], Defaults[4], Defaults[5]
	r.exit[key(shadow)], r.out[key(shadow)] = 1, "head: /etc/shadow: Permission denied"
	r.exit[key(shred)], r.out[key(shred)] = 127, "sh: shred: not found"
	r.fail[key(shell)] = errors.New("container web is not running")
	d := &fakeDetector{alerts: []Alert{
		{Rule: keys.Rule, Container: "web", Time: now.Add(time.Second)},       // seen
		{Rule: shadow.Rule, Container: "web", Time: now.Add(time.Second)},     // blocked and seen
		{Rule: aws.Rule, Container: "other", Time: now.Add(time.Second)},      // another container: does not count
		{Rule: wipe.Rule, Container: "web", Time: now.Add(-10 * time.Minute)}, // before the check: does not count
	}}
	got, err := Check(context.Background(), r, d, "web", Defaults[:6], 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	want := []Status{BlockedSeen, Seen, Missed, Missed, NotRun, NotRun}
	for i, w := range want {
		if got[i].Status != w {
			t.Errorf("%s (%s): status %q, want %q (note %q)", got[i].ID, got[i].Name, got[i].Status, w, got[i].Note)
		}
	}
	if !strings.Contains(got[5].Note, "could not run") || !strings.Contains(got[4].Note, "does not have the tool") {
		t.Errorf("not-run notes: %q / %q", got[5].Note, got[4].Note)
	}
	// the wipe emulation cleans its marker file up, in the same container
	cleaned := false
	for _, x := range r.ran {
		if x == "web|rm -f /var/log/sn-purple.log" {
			cleaned = true
		}
	}
	if !cleaned {
		t.Errorf("cleanup did not run: %v", r.ran)
	}
	s := Summary(got)
	if s[Seen] != 1 || s[BlockedSeen] != 1 || s[Missed] != 2 || s[NotRun] != 2 {
		t.Errorf("summary: %v", s)
	}
}

// A slow engine is waited for: an alert that arrives on a later read still turns "missed" into "seen", and once
// every technique that ran is seen the check stops asking.
func TestSlowEngineIsWaitedFor(t *testing.T) {
	r := &fakeRunner{exit: map[string]int{}, out: map[string]string{}, fail: map[string]error{}}
	d := &lateDetector{after: 2, alert: Alert{Rule: Defaults[1].Rule, Container: "web", Time: time.Now().Add(time.Second)}}
	got, err := Check(context.Background(), r, d, "web", Defaults[1:2], 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Status != Seen || d.calls != 3 {
		t.Fatalf("status %q after %d reads", got[0].Status, d.calls)
	}
}

type lateDetector struct {
	after, calls int
	alert        Alert
}

func (l *lateDetector) Alerts(context.Context, time.Time) ([]Alert, error) {
	l.calls++
	if l.calls > l.after {
		return []Alert{l.alert}, nil
	}
	return nil, nil
}

func TestCheckRefusesBadInput(t *testing.T) {
	r, d := &fakeRunner{}, &fakeDetector{}
	if _, err := Check(context.Background(), r, d, "", Defaults, 0); err == nil {
		t.Error("no container accepted")
	}
	if _, err := Check(context.Background(), r, d, "web", nil, 0); err == nil {
		t.Error("no emulations accepted")
	}
	many := make([]Emulation, MaxEmulations+1)
	if _, err := Check(context.Background(), r, d, "web", many, 0); err == nil {
		t.Error("too many emulations accepted")
	}
	if _, err := Check(context.Background(), r, d, "web", []Emulation{{ID: "x", Run: []string{"true"}}}, 0); err == nil {
		t.Error("an emulation with no rule accepted")
	}
	if _, err := Check(context.Background(), r, &fakeDetector{err: errors.New("down")}, "web", Defaults[:1], 0); err == nil {
		t.Error("a detector that fails was taken for silence")
	}
}

// Falco's JSON output, in the shape falco_outputs.cpp writes it: start-up lines and alerts of other rules mixed in.
func TestParseFalco(t *testing.T) {
	since := time.Date(2026, 12, 19, 6, 0, 0, 0, time.UTC)
	log := strings.Join([]string{
		`Fri Dec 19 06:00:00 2026: Falco version: 0.45.2`,
		`{"hostname":"runner","output":"06:00:01 Warning Sensitive file opened","priority":"Warning","rule":"Read sensitive file untrusted","source":"syscall","tags":["T1555"],"time":"2026-12-19T06:00:01.123456789Z","output_fields":{"container.name":"web","proc.name":"head"}}`,
		`{"rule":"Terminal shell in container","time":"2026-12-19T05:59:00.000000000Z","output_fields":{"container.name":"web"}}`,
		`{"rule":"","time":"2026-12-19T06:00:02Z","output_fields":{}}`,
		`not json {`,
		`{"rule":"Find AWS Credentials","time":"2026-12-19T06:00:03Z","output_fields":{"container.name":"api"}}`,
	}, "\n")
	got := ParseFalco([]byte(log), since)
	if len(got) != 2 || got[0].Rule != "Read sensitive file untrusted" || got[0].Container != "web" ||
		got[1].Rule != "Find AWS Credentials" || got[1].Container != "api" {
		t.Fatalf("alerts: %+v", got)
	}
}

// Every shipped emulation stands for an ATT&CK technique, names a rule and cleans up after any file it writes.
func TestDefaultsAreComplete(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range Defaults {
		if e.ID == "" || seen[e.ID] || !strings.HasPrefix(e.Technique, "T") || e.Rule == "" || len(e.Run) == 0 {
			t.Errorf("incomplete or duplicate emulation: %+v", e)
		}
		seen[e.ID] = true
		if strings.Contains(strings.Join(e.Run, " "), "/tmp/") || strings.Contains(strings.Join(e.Run, " "), "/var/log/") {
			if len(e.Cleanup) == 0 {
				t.Errorf("%s writes a file but does not clean it up", e.ID)
			}
		}
	}
}

// The real check: Falco and a target container on this Docker host (the CI mirror job sets SN_PURPLE_FALCO=1).
func TestRealPurpleWithFalco(t *testing.T) {
	if os.Getenv("SN_PURPLE_FALCO") != "1" {
		t.Skip("set SN_PURPLE_FALCO=1 on a Docker host with eBPF (the CI mirror job does)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	d := Docker{Cmd: []string{"docker"}, Falco: "sn-purple-falco-test"}
	d.StopFalco(ctx)
	if err := d.StartFalco(ctx); err != nil {
		t.Fatal(err)
	}
	defer d.StopFalco(context.Background())
	target := "sn-purple-target-test"
	run(t, ctx, "docker", "rm", "-f", target)
	run(t, ctx, "docker", "run", "-d", "--name", target, "ubuntu:24.04", "sleep", "600")
	defer run(t, context.Background(), "docker", "rm", "-f", target)
	if err := d.Ready(ctx, 3*time.Minute); err != nil {
		t.Fatal(err)
	}
	got, err := Check(ctx, d, d, target, Defaults, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range got {
		t.Logf("%s %-10s %-17s %s %s", r.ID, r.Technique, r.Status, r.Rule, r.Note)
		// an undefended container must show every technique as seen: missed here means the rule or the
		// emulation is wrong, and a check that cannot tell would be a false promise
		if r.Status != Seen {
			t.Errorf("%s (%s) on an undefended container: %s", r.ID, r.Name, r.Status)
		}
	}
}

func run(t *testing.T, ctx context.Context, name string, args ...string) {
	t.Helper()
	_ = execCommand(ctx, name, args...)
}
