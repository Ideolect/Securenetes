package license

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

type fixture struct {
	Kid, Pub, Business, Expired, Forged string
}

func load(t *testing.T) (fixture, map[string]string) {
	raw, err := os.ReadFile("../../testdata/license.json")
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	_ = json.Unmarshal(raw, &f)
	return f, map[string]string{f.Kid: f.Pub}
}

func TestPythonIssuedLicenceVerifiesInGo(t *testing.T) {
	f, pubs := load(t)
	p, err := Verify(f.Business, time.Now(), pubs)
	if err != nil {
		t.Fatal(err)
	}
	e := FromPayload(p)
	if e.Plan != "business" || !e.Allows("mirror") || !e.Allows("fix") || e.Allows("anything") {
		t.Fatalf("wrong entitlement %+v", e)
	}
}

func TestForgedExpiredAndUnknownKeyAreRefused(t *testing.T) {
	f, pubs := load(t)
	if _, err := Verify(f.Forged, time.Now(), pubs); err == nil {
		t.Error("an edited licence must be refused")
	}
	if _, err := Verify(f.Expired, time.Now(), pubs); err == nil {
		t.Error("an expired licence must be refused")
	}
	if _, err := Verify(f.Business, time.Now(), map[string]string{}); err == nil {
		t.Error("a licence from an unknown key must be refused")
	}
	if _, err := Verify("SN1.e30.AA", time.Now(), pubs); err == nil {
		t.Error("garbage must be refused")
	}
}

func TestNoLicenceIsFreeNotACrash(t *testing.T) {
	t.Setenv("SECURENETES_LICENSE", "")
	t.Setenv("SECURENETES_LICENSE_FILE", "/nonexistent/sn")
	e := Load("")
	if e.Plan != "free" || !e.Allows("scan") || e.Allows("fix") {
		t.Fatalf("got %+v", e)
	}
	if CheapestPlanWith("mirror") != "Starter" || CheapestPlanWith("fix") != "Starter" || CheapestPlanWith("gate") != "Starter" { // the whole core is in every paid plan
		t.Error("upgrade hints are wrong")
	}
}
