package billing

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Pages link the dashboard scripts and styles by this build's version, so browsers cache them for a year and a
// deploy is still seen at once; the pages themselves are never cached.
func TestAssetVersioning(t *testing.T) {
	e := setup(t)
	h, err := Handler(e.svc, strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	get := func(path string) (*http.Response, string) {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	if len(assetVersion) != 12 {
		t.Fatalf("assetVersion %q", assetVersion)
	}
	for _, page := range []string{"/app", "/", "/pay"} {
		resp, body := get(page)
		if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d %q", page, resp.StatusCode, resp.Header.Get("Cache-Control"))
		}
		if strings.Contains(body, `"/app/assist.js"`) || (page != "/pay" && !strings.Contains(body, `"/app/assist.js?v=`+assetVersion+`"`)) {
			t.Fatalf("%s links the assistant without the build version", page) // /pay has it only while everything is free
		}
	}
	if _, body := get("/app"); !strings.Contains(body, `"/app/app.js?v=`+assetVersion+`"`) || !strings.Contains(body, `id="boot"`) {
		t.Fatal("/app must link app.js by version and show the loading screen before any script runs")
	}
	resp, body := get("/app/app.js?v=" + assetVersion)
	if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "public, max-age=31536000, immutable" || body == "" {
		t.Fatalf("versioned asset: %d %q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	for _, path := range []string{"/app/app.js", "/app/app.css?v=old"} {
		if resp, _ := get(path); resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-cache" {
			t.Fatalf("%s: an unversioned or old link must be revalidated: %q", path, resp.Header.Get("Cache-Control"))
		}
	}
}

// Every page links the icon, and the icons are served with their types.
func TestIcons(t *testing.T) {
	e := setup(t)
	h, err := Handler(e.svc, strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	for path, ct := range map[string]string{"/favicon.svg": "image/svg+xml", "/favicon.ico": "image/png", "/apple-touch-icon.png": "image/png"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != ct || len(b) < 100 {
			t.Fatalf("%s: %d %q %d bytes", path, resp.StatusCode, resp.Header.Get("Content-Type"), len(b))
		}
	}
	for _, page := range []string{"/", "/pay", "/app"} {
		resp, err := http.Get(srv.URL + page)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(b), `<link rel="icon" href="/favicon.svg"`) {
			t.Fatalf("%s does not link the icon", page)
		}
	}
}
