// Package purple checks the defence the way an attacker would meet it: it runs ATT&CK technique emulations inside a
// container of the mirror while a detection engine (Falco) watches, and reports for each technique whether the
// defence blocked it, saw it, or missed it. Nothing is assumed: a technique counts as seen only when the engine's
// own alert, for that rule and that container, arrives after the emulation started.
//
// Every emulation is harmless and undone: it reads, searches or writes only its own marker files, so it can run on
// any mirror container. A tool the image does not have makes the technique "not run", never "missed".
package purple

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// Emulation is one technique, run as a plain argv inside the target (no host shell ever sees it).
type Emulation struct {
	ID        string   `json:"id"`
	Technique string   `json:"technique"` // MITRE ATT&CK id the emulation stands for
	Name      string   `json:"name"`
	Rule      string   `json:"rule"` // the Falco default rule that should see it
	Run       []string `json:"run"`
	TTY       bool     `json:"tty,omitempty"`     // run with a terminal (an interactive shell in a container)
	Cleanup   []string `json:"cleanup,omitempty"` // undoes what Run left behind; its result never changes the verdict
}

// Defaults are the emulations shipped. Each Rule is a rule of Falco's default set (falcosecurity/rules,
// rules/falco_rules.yaml, maturity stable), and each Run meets that rule's condition as written there.
var Defaults = []Emulation{
	{ID: "PUR-001", Technique: "T1555", Name: "read the password hashes", Rule: "Read sensitive file untrusted",
		Run: []string{"head", "-c", "1", "/etc/shadow"}},
	{ID: "PUR-002", Technique: "T1552.001", Name: "search for private SSH keys", Rule: "Search Private Keys or Passwords",
		Run: []string{"find", "/root", "-name", "id_rsa"}},
	{ID: "PUR-003", Technique: "T1552", Name: "search for AWS credentials", Rule: "Find AWS Credentials",
		Run: []string{"find", "/root", "-path", "/root/.aws/credentials"}},
	{ID: "PUR-004", Technique: "T1070", Name: "wipe a log file", Rule: "Clear Log Activities",
		Run:     []string{"sh", "-c", "mkdir -p /var/log && : > /var/log/sn-purple.log"},
		Cleanup: []string{"rm", "-f", "/var/log/sn-purple.log"}},
	{ID: "PUR-005", Technique: "T1485", Name: "destroy data with shred", Rule: "Remove Bulk Data from Disk",
		Run:     []string{"sh", "-c", "echo sn > /tmp/sn-purple-data && shred -u /tmp/sn-purple-data"},
		Cleanup: []string{"rm", "-f", "/tmp/sn-purple-data"}},
	{ID: "PUR-006", Technique: "T1059", Name: "open an interactive shell in the container", Rule: "Terminal shell in container",
		Run: []string{"sh", "-c", "true"}, TTY: true},
	// A binary that was not in the image, written and run (Falco tags this rule as persistence, TA0003). On a
	// BusyBox image the copy must keep the name busybox, or it would refuse to start.
	{ID: "PUR-007", Technique: "T1105", Name: "drop a new binary and run it", Rule: "Drop and execute new binary in container",
		Run: []string{"sh", "-c", "if [ -e /bin/busybox ]; then cp /bin/busybox /tmp/busybox && /tmp/busybox true; " +
			"else cp /bin/true /tmp/sn-purple-bin && /tmp/sn-purple-bin; fi"},
		Cleanup: []string{"rm", "-f", "/tmp/busybox", "/tmp/sn-purple-bin"}},
}

// Status is the verdict for one technique.
type Status string

const (
	Blocked     Status = "blocked"          // the defence stopped it, and the engine did not report it
	BlockedSeen Status = "blocked and seen" // stopped and reported
	Seen        Status = "seen"             // it ran and the engine reported it
	Missed      Status = "missed"           // it ran and nothing stopped or reported it
	NotRun      Status = "not run"          // it could not run here (a missing tool, a container that is gone)
)

// Result is one technique's outcome.
type Result struct {
	Emulation
	Status Status `json:"status"`
	Exit   int    `json:"exit"`
	Note   string `json:"note,omitempty"`
}

// Alert is one detection: the rule that fired, the container it named, and when.
type Alert struct {
	Rule      string
	Container string
	Time      time.Time
}

// Runner runs an argv inside a container and gives back its exit code and combined output.
type Runner interface {
	Exec(ctx context.Context, container string, tty bool, argv []string) (exit int, out string, err error)
}

// Detector gives every alert the engine raised since a time.
type Detector interface {
	Alerts(ctx context.Context, since time.Time) ([]Alert, error)
}

// MaxEmulations bounds one check, so a list read from anywhere cannot run without end.
const MaxEmulations = 64

// Check runs each emulation in the container, then waits up to wait for the detector to report what it saw, and
// returns one result per emulation, in order. The detector is asked again until every technique that ran is seen
// or the wait is over, so a slow engine is waited for and a quiet one is not.
func Check(ctx context.Context, r Runner, d Detector, container string, list []Emulation, wait time.Duration) ([]Result, error) {
	if container == "" {
		return nil, errors.New("SOLUTION: name the mirror container to run the emulations in")
	}
	if len(list) == 0 || len(list) > MaxEmulations {
		return nil, fmt.Errorf("SOLUTION: give between 1 and %d emulations (got %d)", MaxEmulations, len(list))
	}
	start := time.Now().Add(-time.Second) // the engine's clock may be a little behind
	out := make([]Result, len(list))
	for i, e := range list {
		if len(e.Run) == 0 || e.Rule == "" {
			return nil, fmt.Errorf("emulation %q needs a command and a rule", e.ID)
		}
		out[i] = Result{Emulation: e}
		code, text, err := r.Exec(ctx, container, e.TTY, e.Run)
		out[i].Exit = code
		switch {
		case err != nil:
			out[i].Status, out[i].Note = NotRun, "could not run in the container: "+oneLine(err.Error())
		case missingTool(code, text):
			out[i].Status, out[i].Note = NotRun, "the image does not have the tool this emulation needs"
		case code != 0 && denied(text):
			out[i].Status, out[i].Note = Blocked, "the defence refused it: "+oneLine(text)
		default:
			out[i].Status = Missed // until the engine says otherwise
		}
		if len(e.Cleanup) > 0 {
			_, _, _ = r.Exec(ctx, container, false, e.Cleanup) // best effort: only marker files are touched
		}
	}
	deadline := time.Now().Add(wait)
	for {
		alerts, err := d.Alerts(ctx, start)
		if err != nil {
			return out, fmt.Errorf("read the detection engine's alerts: %w", err)
		}
		if mark(out, alerts, container) || !time.Now().Before(deadline) {
			return out, nil
		}
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// mark sets each result the alerts confirm, and reports whether nothing that ran is still waiting to be seen.
func mark(out []Result, alerts []Alert, container string) bool {
	fired := map[string]bool{}
	for _, a := range alerts {
		if a.Container == container {
			fired[a.Rule] = true
		}
	}
	done := true
	for i := range out {
		switch out[i].Status {
		case Missed:
			if fired[out[i].Rule] {
				out[i].Status = Seen
			} else {
				done = false
			}
		case Blocked:
			if fired[out[i].Rule] {
				out[i].Status = BlockedSeen
			} else {
				done = false
			}
		}
	}
	return done
}

func missingTool(code int, text string) bool {
	if code == 126 || code == 127 {
		return true
	}
	t := strings.ToLower(text)
	return code != 0 && (strings.Contains(t, "not found") || strings.Contains(t, "executable file not found"))
}

func denied(text string) bool {
	t := strings.ToLower(text)
	return strings.Contains(t, "permission denied") || strings.Contains(t, "operation not permitted")
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200])
	}
	return s
}

// Summary counts the results by status.
func Summary(rs []Result) map[Status]int {
	m := map[Status]int{}
	for _, r := range rs {
		m[r.Status]++
	}
	return m
}

// maxAlertBytes bounds what is read from the engine's log in one call.
const maxAlertBytes = 16 << 20

// ParseFalco reads Falco's JSON output (json_output=true: one alert per line) and keeps every alert at or after
// since. Lines that are not alerts (start-up messages) are skipped; an alert must name its rule.
func ParseFalco(data []byte, since time.Time) []Alert {
	if len(data) > maxAlertBytes {
		data = data[len(data)-maxAlertBytes:]
	}
	var out []Alert
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var a struct {
			Rule   string         `json:"rule"`
			Time   string         `json:"time"`
			Fields map[string]any `json:"output_fields"`
		}
		if json.Unmarshal(line, &a) != nil || a.Rule == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, a.Time)
		if err != nil || t.Before(since) {
			continue
		}
		name, _ := a.Fields["container.name"].(string)
		out = append(out, Alert{Rule: a.Rule, Container: name, Time: t})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out
}

// Docker runs emulations with `docker exec` and reads Falco from its container's log.
type Docker struct {
	Cmd   []string // the docker command, e.g. ["docker"] or ["sudo", "docker"]
	Falco string   // the Falco container's name
}

// FalcoImage is the detection engine, pinned by digest (Falco 0.45.2, Apache-2.0, with its default rules).
const FalcoImage = "falcosecurity/falco:0.45.2@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e"

// Exec runs argv inside the container; a non-zero exit is a result, not an error.
func (d Docker) Exec(ctx context.Context, container string, tty bool, argv []string) (int, string, error) {
	args := append(append([]string{}, d.Cmd[1:]...), "exec")
	if tty {
		args = append(args, "-t")
	}
	args = append(append(args, container), argv...)
	cmd := exec.CommandContext(ctx, d.Cmd[0], args...)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if code := ee.ExitCode(); code > 0 && code != 125 { // 125 is docker itself failing, not the command
			return code, buf.String(), nil
		}
	}
	if err != nil {
		return -1, buf.String(), fmt.Errorf("%v: %s", err, oneLine(buf.String()))
	}
	return 0, buf.String(), nil
}

// Alerts reads the Falco container's log.
func (d Docker) Alerts(ctx context.Context, since time.Time) ([]Alert, error) {
	args := append(append([]string{}, d.Cmd[1:]...), "logs", d.Falco)
	cmd := exec.CommandContext(ctx, d.Cmd[0], args...)
	var outb, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &outb, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("docker logs %s: %v: %s", d.Falco, err, oneLine(errb.String()))
	}
	return ParseFalco(outb.Bytes(), since), nil
}

// StartFalco starts the engine with its default rules and JSON alerts, watching every container on this Docker
// host through the kernel (modern eBPF). It needs a privileged container, as Falco itself documents.
func (d Docker) StartFalco(ctx context.Context) error {
	args := append(append([]string{}, d.Cmd[1:]...), "run", "-d", "--name", d.Falco, "--privileged",
		"-v", "/var/run/docker.sock:/host/var/run/docker.sock", "-v", "/proc:/host/proc:ro", "-v", "/etc:/host/etc:ro",
		FalcoImage, "falco", "-o", "engine.kind=modern_ebpf", "-o", "json_output=true")
	if out, err := exec.CommandContext(ctx, d.Cmd[0], args...).CombinedOutput(); err != nil {
		return fmt.Errorf("start Falco: %v: %s", err, oneLine(string(out)))
	}
	return nil
}

// Ready waits until the engine reports it is watching, so no emulation runs before it can be seen.
func (d Docker) Ready(ctx context.Context, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		args := append(append([]string{}, d.Cmd[1:]...), "logs", d.Falco)
		out, _ := exec.CommandContext(ctx, d.Cmd[0], args...).CombinedOutput()
		if bytes.Contains(out, []byte("Opening 'syscall' source with modern BPF probe")) {
			time.Sleep(3 * time.Second) // the probe attaches right after this line
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("SOLUTION: Falco did not start within %s; read `docker logs %s` (it needs a kernel with eBPF and a privileged container)", wait, d.Falco)
}

// StopFalco removes the engine's container.
func (d Docker) StopFalco(ctx context.Context) {
	args := append(append([]string{}, d.Cmd[1:]...), "rm", "-f", d.Falco)
	_ = exec.CommandContext(ctx, d.Cmd[0], args...).Run()
}

// execCommand runs a command and ignores its output (used to set up and remove test containers).
func execCommand(ctx context.Context, name string, args ...string) error {
	return exec.CommandContext(ctx, name, args...).Run()
}
