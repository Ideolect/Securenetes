package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/dash"
	"github.com/mzpworkspace/securenetes/internal/license"
)

// `report --push` sends the check to the company's dashboard (a real billing server here); without a key or with
// a failing server it says so and the check's own result stays the same.
func TestReportPushFillsTheDashboard(t *testing.T) {
	svc, url := billingServer(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("SECURENETES_BILLING_URL", url)
	t.Setenv("SECURENETES_API_KEY", "")
	t.Setenv("SECURENETES_LICENSE", "")
	t.Setenv("GITHUB_REPOSITORY", "acme/shop")
	t.Setenv("GITHUB_SHA", "1a2b3c4d5e6f")

	args := []string{"report", "--k8s", "../../examples/vulnerable", "--fail-on", "high", "-o", t.TempDir() + "/r.md"}
	var out, errb bytes.Buffer
	base := run(args, &out, &errb)

	out.Reset()
	errb.Reset()
	if code := run(append(args, "--push"), &out, &errb); code != base || !strings.Contains(errb.String(), "license login") {
		t.Fatalf("push with no key changed the result or said nothing: %d vs %d %s", code, base, errb.String())
	}

	kt := strings.Split(signup(t, url, "dev@shop.example"), "|")
	if _, err := license.SaveKey(kt[0]); err != nil {
		t.Fatal(err)
	}
	errb.Reset()
	if code := run(append(args, "--push"), &out, &errb); code != base || !strings.Contains(errb.String(), "dashboard updated") {
		t.Fatalf("push: %d %s", code, errb.String())
	}
	o, err := svc.Overview(kt[1])
	if err != nil || len(o) != 1 || o[0].Source != "acme/shop" || o[0].Commit != "1a2b3c4d5e6f" || o[0].Counts["critical"] == 0 {
		t.Fatalf("dashboard: %+v %v", o, err)
	}
	body, _ := svc.ReportBody(kt[1], o[0].ReportID)
	r, err := dash.Parse(body)
	if err != nil || r.Graph == nil || len(r.Graph.Paths) == 0 || len(r.Graph.Choke) == 0 {
		t.Fatalf("graph did not arrive: %v", err)
	}
	if strings.Contains(string(body), "hunter2") { // the fake password inside the example manifests
		t.Fatal("a value from the files travelled to the dashboard")
	}

	// a dry run shows exactly what would be sent and sends nothing
	errb.Reset()
	run(append(args, "--push-dry-run"), &out, &errb)
	if _, err := dash.Parse([]byte(errb.String())); err != nil {
		t.Fatalf("dry run is not the report: %v", err)
	}
	if o, _ := svc.Overview(kt[1]); len(o[0].Trend) != 1 {
		t.Fatal("the dry run was sent")
	}
}
