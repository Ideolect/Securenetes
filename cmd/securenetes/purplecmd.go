package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/internal/purple"
)

const purpleUsage = "securenetes purple CONTAINER [--falco NAME | --start-falco] [--docker \"sudo docker\"] [--wait 30s] [--json]"

// cmdPurple runs the ATT&CK emulations inside a mirror container while Falco watches, and says per technique
// whether the defence blocked it, saw it or missed it. Exit 2 when any technique that ran was missed.
func cmdPurple(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"json", "start-falco"}, strs: map[string]string{"falco": "", "docker": "docker", "wait": "30s"},
		minPos: 1, usage: purpleUsage}, args, nil)
	if err != nil {
		return 0, err
	}
	if len(o.pos) != 1 {
		return 0, usageErr(purpleUsage)
	}
	wait, err := time.ParseDuration(o.str("wait"))
	if err != nil || wait <= 0 || wait > 10*time.Minute {
		return 0, usageErr("--wait takes a duration up to 10m, e.g. 30s")
	}
	dockerCmd := strings.Fields(o.str("docker"))
	if len(dockerCmd) == 0 {
		return 0, usageErr("--docker needs a command")
	}
	d := purple.Docker{Cmd: dockerCmd, Falco: o.str("falco")}
	ctxt, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	switch {
	case o.b["start-falco"]:
		if d.Falco == "" {
			d.Falco = "sn-purple-falco"
		}
		if err := d.StartFalco(ctxt); err != nil {
			return 0, refuse("run on a Docker host whose kernel has eBPF, with the right to start a privileged container", err.Error())
		}
		defer d.StopFalco(context.Background())
		if err := d.Ready(ctxt, 3*time.Minute); err != nil {
			return 0, err
		}
	case d.Falco == "":
		return 0, usageErr("name the running Falco container with --falco NAME, or pass --start-falco")
	}
	res, err := purple.Check(ctxt, d, d, o.pos[0], purple.Defaults, wait)
	if err != nil {
		return 0, err
	}
	sum := purple.Summary(res)
	if o.b["json"] {
		jsonOut(c.stdout, map[string]any{"container": o.pos[0], "results": res, "summary": sum})
	} else {
		for _, r := range res {
			fmt.Fprintf(c.stdout, "%-16s %-10s %s  (%s, Falco rule %q)\n", r.Status, r.Technique, r.Name, r.ID, r.Rule)
			if r.Note != "" {
				fmt.Fprintf(c.stdout, "                 %s\n", r.Note)
			}
		}
		fmt.Fprintf(c.stdout, "\n%d blocked, %d seen, %d missed, %d not run, of %d techniques on %s.\n",
			sum[purple.Blocked]+sum[purple.BlockedSeen], sum[purple.Seen]+sum[purple.BlockedSeen], sum[purple.Missed],
			sum[purple.NotRun], len(res), o.pos[0])
	}
	if sum[purple.Missed] > 0 {
		return exitFailOn, nil
	}
	return exitOK, nil
}
