package billing

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The embedded manifest is a copy of the repository root funding.json; they must never drift apart.
func TestFundingManifestMatchesRoot(t *testing.T) {
	root, err := os.ReadFile("../../funding.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(root, fundingManifest) {
		t.Fatal("internal/billing/funding.json differs from the root funding.json: copy the root file over it")
	}
}

// The manifest follows funding.json v1.1.1: required fields, enums, limits, and every plan names a known channel.
func TestFundingManifestValid(t *testing.T) {
	var m struct {
		Entity struct {
			Type, Role, Name, Email, Description string
			WebpageURL                           struct{ URL string } `json:"webpageUrl"`
		}
		Projects []struct {
			GUID, Name, Description string
			WebpageURL              struct{ URL string }            `json:"webpageUrl"`
			RepositoryURL           struct{ URL, WellKnown string } `json:"repositoryUrl"`
			Licenses, Tags          []string
		}
		Funding struct {
			Channels []struct{ GUID, Type string }
			Plans    []struct {
				GUID, Status, Name, Currency, Frequency string
				Amount                                  *float64
				Channels                                []string
			}
		}
	}
	dec := json.NewDecoder(bytes.NewReader(fundingManifest))
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	in := func(v string, ok ...string) bool {
		for _, o := range ok {
			if v == o {
				return true
			}
		}
		return false
	}
	slug := regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	url := func(u string) bool { return strings.HasPrefix(u, "https://") && len(u) <= 250 }
	e := m.Entity
	if !in(e.Type, "individual", "group", "organisation", "other") || !in(e.Role, "owner", "steward", "maintainer", "contributor", "other") ||
		e.Name == "" || !strings.Contains(e.Email, "@") || e.Description == "" || len(e.Description) > 2000 || !url(e.WebpageURL.URL) {
		t.Fatalf("entity: %+v", e)
	}
	if len(m.Projects) == 0 {
		t.Fatal("no project")
	}
	for _, p := range m.Projects {
		if !slug.MatchString(p.GUID) || p.Name == "" || p.Description == "" || len(p.Description) > 2000 ||
			!url(p.WebpageURL.URL) || !url(p.RepositoryURL.URL) || (p.RepositoryURL.WellKnown != "" && !url(p.RepositoryURL.WellKnown)) ||
			len(p.Licenses) == 0 || len(p.Licenses) > 5 || len(p.Tags) == 0 || len(p.Tags) > 10 {
			t.Fatalf("project: %+v", p)
		}
		for _, l := range p.Licenses {
			if !strings.HasPrefix(l, "spdx:") {
				t.Fatalf("licence %q", l)
			}
		}
		for _, tag := range p.Tags {
			if !slug.MatchString(tag) {
				t.Fatalf("tag %q", tag)
			}
		}
	}
	channels := map[string]bool{}
	for _, c := range m.Funding.Channels {
		if !slug.MatchString(c.GUID) || !in(c.Type, "bank", "payment-provider", "cheque", "cash", "other") {
			t.Fatalf("channel: %+v", c)
		}
		channels[c.GUID] = true
	}
	if len(channels) == 0 || len(m.Funding.Plans) == 0 {
		t.Fatal("funding needs channels and plans")
	}
	for _, p := range m.Funding.Plans {
		if !slug.MatchString(p.GUID) || !in(p.Status, "active", "inactive") || p.Name == "" || p.Amount == nil || *p.Amount < 0 ||
			len(p.Currency) != 3 || !in(p.Frequency, "one-time", "weekly", "fortnightly", "monthly", "yearly", "other") || len(p.Channels) == 0 {
			t.Fatalf("plan: %+v", p)
		}
		for _, c := range p.Channels {
			if !channels[c] {
				t.Fatalf("plan %s names unknown channel %s", p.GUID, c)
			}
		}
	}
	// the repository's well-known file must authorise the manifest URLs it is published at
	wk, err := os.ReadFile("../../.well-known/funding-manifest-urls")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wk), "https://securenetes.storive.in/funding.json") {
		t.Fatal(".well-known/funding-manifest-urls must list the site manifest")
	}
}

func TestFundingRoutes(t *testing.T) {
	e := setup(t)
	h, err := Handler(e.svc, strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	get := func(path string) (*http.Response, []byte) {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}
	resp, b := get("/funding.json")
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/json" || !bytes.Equal(b, fundingManifest) ||
		resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("funding.json: %d %s", resp.StatusCode, resp.Header)
	}
	resp, b = get("/.well-known/funding-manifest-urls")
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") || string(b) != fundingURLs {
		t.Fatalf("well-known: %d %q", resp.StatusCode, b)
	}
}
