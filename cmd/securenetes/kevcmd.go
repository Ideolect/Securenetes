package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/internal/exploited"
)

const kevUsage = "securenetes kev update [--kev-file F --epss-file F] | status [--json] | CVE-YYYY-N..."

// kevDir is where the copy of CISA KEV and FIRST EPSS lives (SN_KEV_DIR: a folder shared on a machine with no way out).
func kevDir() string {
	if d := os.Getenv("SN_KEV_DIR"); d != "" {
		return d
	}
	return filepath.Join(filepath.Dir(cacheDir()), "exploited")
}

// cmdKEV fetches, shows and asks the copy of what attackers use: CISA's Known Exploited Vulnerabilities catalog
// and FIRST's EPSS scores. Both are public; they are downloaded whole, so no CVE of the company leaves the machine.
func cmdKEV(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"json"}, strs: map[string]string{"kev-file": "", "epss-file": ""}, minPos: 1,
		usage: kevUsage}, args, nil)
	if err != nil {
		return 0, err
	}
	switch o.pos[0] {
	case "update":
		if len(o.pos) != 1 {
			return 0, usageErr(kevUsage)
		}
		var db *exploited.DB
		var err error
		if o.str("kev-file") != "" || o.str("epss-file") != "" {
			db, err = exploited.Import(kevDir(), o.str("kev-file"), o.str("epss-file"), time.Now())
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			db, err = exploited.Update(ctx, kevDir(), exploited.DefaultSources("securenetes/"+version), time.Now())
		}
		if db != nil {
			exploited.Use(db)
			fmt.Fprintf(c.stdout, "%s\n    in %s\n", db.Info(), kevDir())
		}
		if err != nil {
			fmt.Fprintf(c.stderr, "SOLUTION: allow HTTPS to www.cisa.gov and epss.empiricalsecurity.com (or set SN_KEV_URL / "+
				"SN_EPSS_URL to your own copies), or download both files and run `securenetes kev update --kev-file F "+
				"--epss-file F`.\n    problem:  %s\n", strings.ReplaceAll(err.Error(), "\n", "; "))
			return exitFailOn, nil
		}
		return exitOK, nil
	case "status":
		if len(o.pos) != 1 {
			return 0, usageErr(kevUsage)
		}
		db, err := exploited.Current()
		if err != nil {
			fmt.Fprintf(c.stderr, "SOLUTION: run `securenetes kev update` to replace it.\n    problem:  the copy in %s is "+
				"unreadable: %v\n", kevDir(), err)
			return exitFailOn, nil
		}
		info := db.Info()
		if o.b["json"] {
			jsonOut(c.stdout, map[string]any{"dir": kevDir(), "fresh": info.Fresh(time.Now()), "info": info})
			return exitOK, nil
		}
		fmt.Fprintf(c.stdout, "%s\n    in %s\n", info, kevDir())
		if !info.Fresh(time.Now()) {
			fmt.Fprintln(c.stdout, "SOLUTION: run `securenetes kev update`: the copy is missing or older than a day (both "+
				"feeds change daily; runs that go online fetch them by themselves).")
		}
		return exitOK, nil
	}
	db, err := exploited.Current()
	if err != nil || db == nil || db.Info().KEVCount+db.Info().EPSSCount == 0 {
		return 0, refuse("run `securenetes kev update` first.", "no copy of CISA KEV and FIRST EPSS on this machine")
	}
	code := exitOK
	for _, a := range o.pos {
		id := strings.ToUpper(a)
		if len(exploited.IDs(id)) != 1 || exploited.IDs(id)[0] != id {
			return 0, usageErr(a + " is not a CVE id (CVE-YYYY-NNNN)")
		}
		m, ok := db.Lookup(id)
		switch {
		case !ok:
			fmt.Fprintf(c.stdout, "%s: not on CISA KEV and not scored by FIRST EPSS (copy: %s)\n", id, db.Info())
		case m.KEV:
			code = exitFailOn
			rw := ""
			if m.Ransomware {
				rw = ", used in ransomware campaigns"
			}
			fmt.Fprintf(c.stdout, "%s: EXPLOITED IN THE WILD (CISA KEV since %s%s): %s\n", id, m.Added, rw, m.Name)
		default:
			fmt.Fprintf(c.stdout, "%s: not on CISA KEV\n", id)
		}
		if m.HasEPSS {
			fmt.Fprintf(c.stdout, "    %s; FIRST scores of %s\n", m.EPSSText(), db.Info().EPSSDate[:min(10, len(db.Info().EPSSDate))])
		}
	}
	return code, nil
}

// freshKEV fetches CISA KEV and FIRST EPSS again when the copy is older than a day, for a run that goes online
// anyway. A failure leaves the old copy (or none) and says so: the marks are then as old as the copy.
func freshKEV(c *ctx) {
	if os.Getenv("SN_KEV_UPDATE") == "off" {
		return
	}
	if db, err := exploited.Current(); err == nil && db.Info().Fresh(time.Now()) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	db, err := exploited.Update(ctx, kevDir(), exploited.DefaultSources("securenetes/"+version), time.Now())
	if db != nil {
		exploited.Use(db)
	}
	if err != nil {
		fmt.Fprintf(c.stderr, "securenetes: SOLUTION: allow HTTPS to www.cisa.gov and epss.empiricalsecurity.com, or run "+
			"`securenetes kev update --kev-file F --epss-file F` with files downloaded elsewhere.\n    problem:  "+
			"could not refresh what attackers use: %s\n    marks now: %s\n", strings.ReplaceAll(err.Error(), "\n", "; "), exploited.Status())
		return
	}
	fmt.Fprintf(c.stderr, "attackers' CVEs refreshed: %s\n", db.Info())
}
