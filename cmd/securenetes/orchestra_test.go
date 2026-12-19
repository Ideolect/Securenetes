package main

import (
	"os"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/orchestra"
)

func TestOrchestraWorkflowArgvAcceptedByCommandUsage(t *testing.T) {
	usageFiles := map[string]string{
		"auto":    "on.go",
		"on":      "on.go",
		"sweep":   "sweepcmd.go",
		"respond": "on.go",
		"collect": "hostcmd.go",
		"verify":  "cmds.go",
	}
	for name, wf := range orchestra.Workflows {
		workflowParams := orchestra.Params{Paths: []string{"/srv/app"}, Mode: "normal", Out: "/tmp/securenetes-out", Online: true, Labels: []string{"edge"}}
		switch name {
		case "verify":
			workflowParams.TwinContext = "sn-mirror"
		case "respond":
			workflowParams = orchestra.Params{Paths: []string{"/srv/app"}, Compromised: []string{"Pod/default/app"}, TwinContext: "sn-mirror", Labels: []string{"edge"}}
		case "collect-host":
			workflowParams = orchestra.Params{Out: "/tmp/securenetes-out", Labels: []string{"edge"}}
		}
		for _, step := range wf.Steps {
			if step.Kind != orchestra.StepTask {
				continue
			}
			argv, err := step.Build(workflowParams)
			if err != nil {
				t.Fatalf("%s/%s build: %v", name, step.Name, err)
			}
			if err := orchestra.CheckArgv(argv); err != nil {
				t.Fatalf("%s/%s argv rejected: %v", name, step.Name, err)
			}
			source, err := os.ReadFile(usageFiles[argv[0]])
			if err != nil {
				t.Fatalf("%s/%s usage source: %v", name, step.Name, err)
			}
			for i := 1; i < len(argv); i++ {
				if strings.HasPrefix(argv[i], "--") {
					flag := argv[i]
					if !strings.Contains(string(source), flag) {
						t.Errorf("%s/%s flag %s is absent from command usage/source", name, step.Name, flag)
					}
				}
			}
		}
	}
}
