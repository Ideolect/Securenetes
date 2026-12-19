package orchestra

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Verbs is the allow-list enforced both by the server and by the agent.
var Verbs = map[string]bool{
	"auto": true, "on": true, "sweep": true, "respond": true,
	"collect": true, "verify": true,
}

type StepKind string

const (
	StepTask     StepKind = "task"
	StepApproval StepKind = "approval"
)

type Step struct {
	Name        string
	Kind        StepKind
	Build       func(Params) ([]string, error)
	Require     string
	Timeout     time.Duration
	MaxAttempts int
	Reason      string
}

type Workflow struct {
	Name, Summary string
	Steps         []Step
	Check         func(Params) error
}

type Params struct {
	Paths       []string `json:"paths,omitempty"`
	Mode        string   `json:"mode,omitempty"`
	Out         string   `json:"out,omitempty"`
	Online      bool     `json:"online,omitempty"`
	Compromised []string `json:"compromised,omitempty"`
	TwinContext string   `json:"twin_context,omitempty"`
	Labels      []string `json:"labels,omitempty"`
}

var (
	workflowLabelRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._=-]{0,62}$`)
	contextRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@:/-]{0,252}$`)
	compromisedRe   = regexp.MustCompile(`^[A-Za-z]{2,40}/[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?/[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	modes           = map[string]bool{"normal": true, "deep": true, "ultra": true}
)

func argSafe(what, v string) error {
	switch {
	case v == "":
		return fmt.Errorf("%s is empty", what)
	case len(v) > 4096:
		return fmt.Errorf("%s is longer than 4096 characters", what)
	case strings.HasPrefix(v, "-"):
		return fmt.Errorf("%s %q starts with '-'", what, v)
	case strings.ContainsAny(v, "\x00\n\r"):
		return fmt.Errorf("%s contains a control character", what)
	}
	return nil
}

func CheckRunLabels(ls []string) error {
	if len(ls) > 32 {
		return fmt.Errorf("at most 32 labels")
	}
	for _, l := range ls {
		if !workflowLabelRe.MatchString(l) {
			return fmt.Errorf("label %q: use lower-case letters, digits and . _ = - (up to 63)", l)
		}
	}
	return nil
}

func checkBase(p Params) error {
	if len(p.Paths) == 0 || len(p.Paths) > 64 {
		return fmt.Errorf("give 1 to 64 paths")
	}
	for _, x := range p.Paths {
		if err := argSafe("path", x); err != nil {
			return err
		}
	}
	if p.Mode != "" && !modes[p.Mode] {
		return fmt.Errorf("mode must be normal, deep or ultra")
	}
	if p.Out != "" {
		if err := argSafe("out", p.Out); err != nil {
			return err
		}
	}
	if len(p.Compromised) > 0 || p.TwinContext != "" {
		return fmt.Errorf("compromised and twin_context belong to the respond workflow")
	}
	return CheckRunLabels(p.Labels)
}

func noProd(ctx string) error {
	if !contextRe.MatchString(ctx) {
		return fmt.Errorf("twin_context %q is not a valid context name", ctx)
	}
	if strings.Contains(strings.ToLower(ctx), "prod") {
		return fmt.Errorf("twin_context %q names prod: attacks and responses are judged only on the mirror", ctx)
	}
	return nil
}

func onArgs(p Params, apply bool) []string {
	a := append([]string{"on"}, p.Paths...)
	a = append(a, "--json")
	if apply {
		a = append(a, "--apply")
	}
	if p.Mode != "" && !apply {
		a = append(a, "--mode", p.Mode)
	}
	if p.Out != "" {
		a = append(a, "--out", p.Out)
	}
	if p.Online {
		a = append(a, "--online")
	}
	return a
}

var Workflows = map[string]Workflow{
	"check": {
		Name: "check", Summary: "which packs fit and every hole they find (read-only)",
		Check: checkBase,
		Steps: []Step{{Name: "auto", Kind: StepTask, Timeout: 30 * time.Minute, MaxAttempts: 3,
			Build: func(p Params) ([]string, error) {
				a := append(append([]string{"auto"}, p.Paths...), "--json")
				if p.Online {
					a = append(a, "--online")
				}
				return a, nil
			}}},
	},
	"heal": {
		Name: "heal", Summary: "prove on the mirror, require approval, then apply",
		Check: checkBase,
		Steps: []Step{
			{Name: "prove", Kind: StepTask, Timeout: 7 * time.Hour, MaxAttempts: 2, Require: "mirror_passed",
				Build: func(p Params) ([]string, error) { return onArgs(p, false), nil }},
			{Name: "approve-apply", Kind: StepApproval, Reason: "the heal passed the mirror; approve to write it into the real files and lock the holes"},
			{Name: "apply", Kind: StepTask, Timeout: 7 * time.Hour, MaxAttempts: 1, Require: "applied",
				Build: func(p Params) ([]string, error) { return onArgs(p, true), nil }},
		},
	},
	"sweep": {
		Name: "sweep", Summary: "open-source scanners against apps rebuilt in the mirror",
		Check: func(p Params) error {
			if err := checkBase(p); err != nil {
				return err
			}
			if p.Mode == "" {
				return fmt.Errorf("sweep needs mode normal, deep or ultra")
			}
			return nil
		},
		Steps: []Step{{Name: "sweep", Kind: StepTask, Timeout: 7 * time.Hour, MaxAttempts: 2,
			Build: func(p Params) ([]string, error) {
				return append(append([]string{"sweep"}, p.Paths...), "--mode", p.Mode), nil
			}}},
	},
	"verify": {
		Name: "verify", Summary: "every fix and runtime policy judged by the mirror",
		Check: func(p Params) error {
			q := p
			q.TwinContext = ""
			if err := checkBase(q); err != nil {
				return err
			}
			if p.TwinContext == "" {
				return fmt.Errorf("verify needs twin_context")
			}
			return noProd(p.TwinContext)
		},
		Steps: []Step{{Name: "verify", Kind: StepTask, Timeout: time.Hour, MaxAttempts: 3,
			Build: func(p Params) ([]string, error) {
				return append(append([]string{"verify"}, p.Paths...), "--twin-context", p.TwinContext, "--json"), nil
			}}},
	},
	"respond": {
		Name: "respond", Summary: "quarantine, WAF and respawn plans after approval",
		Check: func(p Params) error {
			q := p
			q.TwinContext, q.Compromised = "", nil
			if err := checkBase(q); err != nil {
				return err
			}
			if len(p.Compromised) == 0 || len(p.Compromised) > 64 {
				return fmt.Errorf("respond needs 1 to 64 compromised workloads")
			}
			for _, c := range p.Compromised {
				if !compromisedRe.MatchString(c) {
					return fmt.Errorf("compromised %q is not Kind/namespace/name", c)
				}
			}
			if p.TwinContext == "" {
				return fmt.Errorf("respond needs twin_context")
			}
			return noProd(p.TwinContext)
		},
		Steps: []Step{
			{Name: "approve-respond", Kind: StepApproval, Reason: "quarantine and respawn change running workloads; approve to run the response"},
			{Name: "respond", Kind: StepTask, Timeout: time.Hour, MaxAttempts: 1,
				Build: func(p Params) ([]string, error) {
					a := append([]string{"respond"}, p.Paths...)
					for _, c := range p.Compromised {
						a = append(a, "--compromised", c)
					}
					return append(a, "--twin-context", p.TwinContext), nil
				}},
		},
	},
	"collect-host": {
		Name: "collect-host", Summary: "read this host read-only for the mirror",
		Check: func(p Params) error {
			if len(p.Paths) != 0 || p.Mode != "" || p.Online || len(p.Compromised) > 0 || p.TwinContext != "" {
				return fmt.Errorf("collect-host takes only out and labels")
			}
			if p.Out != "" {
				if err := argSafe("out", p.Out); err != nil {
					return err
				}
			}
			return CheckRunLabels(p.Labels)
		},
		Steps: []Step{{Name: "collect", Kind: StepTask, Timeout: 30 * time.Minute, MaxAttempts: 3,
			Build: func(p Params) ([]string, error) {
				a := []string{"collect", "host"}
				if p.Out != "" {
					a = append(a, "--out", p.Out)
				}
				return a, nil
			}}},
	},
}

func WorkflowNames() []string {
	n := make([]string, 0, len(Workflows))
	for k := range Workflows {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

func ParseParams(workflow string, raw json.RawMessage) (Workflow, Params, error) {
	w, ok := Workflows[workflow]
	if !ok {
		return w, Params{}, fmt.Errorf("unknown workflow %q (known: %s)", workflow, strings.Join(WorkflowNames(), ", "))
	}
	var p Params
	if len(raw) > 0 && string(raw) != "null" {
		d := json.NewDecoder(strings.NewReader(string(raw)))
		d.DisallowUnknownFields()
		if err := d.Decode(&p); err != nil {
			return w, p, fmt.Errorf("params: %v", err)
		}
		var extra any
		if err := d.Decode(&extra); err != io.EOF {
			return w, p, fmt.Errorf("params: trailing JSON")
		}
	}
	if err := w.Check(p); err != nil {
		return w, p, err
	}
	for _, s := range w.Steps {
		if s.Kind != StepTask {
			continue
		}
		argv, err := s.Build(p)
		if err != nil {
			return w, p, err
		}
		if err := CheckArgv(argv); err != nil {
			return w, p, fmt.Errorf("step %s: %v", s.Name, err)
		}
	}
	return w, p, nil
}

func CheckArgv(argv []string) error {
	if len(argv) == 0 || !Verbs[argv[0]] {
		return fmt.Errorf("command must start with one of the allowed verbs")
	}
	if len(argv) > 256 {
		return fmt.Errorf("command has more than 256 arguments")
	}
	for _, a := range argv {
		if a == "" || len(a) > 4096 || strings.ContainsAny(a, "\x00\n\r") {
			return fmt.Errorf("argument %q is empty, too long or has a control character", a)
		}
	}
	return nil
}
