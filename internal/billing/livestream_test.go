package billing

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// signedIn returns a TLS test server and a client signed in to the given company key's dashboard.
func signedIn(t *testing.T, e env, key string) (*httptest.Server, *http.Client) {
	t.Helper()
	h, err := Handler(e.svc, strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	c := srv.Client()
	c.Jar = jar
	req, _ := http.NewRequest("POST", srv.URL+"/app/login", strings.NewReader(`{"secret":"`+key+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", srv.URL)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("sign in: %d", resp.StatusCode)
	}
	return srv, c
}

type sse struct {
	id, typ string
	data    map[string]any
}

// readEvents reads events from an open stream into a channel until the body closes.
func readEvents(t *testing.T, resp *http.Response) <-chan sse {
	out := make(chan sse, 64)
	go func() {
		defer close(out)
		sc := bufio.NewScanner(resp.Body)
		var cur sse
		for sc.Scan() {
			line := sc.Text()
			switch {
			case line == "":
				if cur.typ != "" {
					out <- cur
				}
				cur = sse{}
			case strings.HasPrefix(line, "id: "):
				cur.id = line[4:]
			case strings.HasPrefix(line, "event: "):
				cur.typ = line[7:]
			case strings.HasPrefix(line, "data: "):
				_ = json.Unmarshal([]byte(line[6:]), &cur.data)
			}
		}
	}()
	return out
}

func nextEvent(t *testing.T, ch <-chan sse, typ string) sse {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				t.Fatalf("stream closed before %s", typ)
			}
			if ev.typ == typ {
				return ev
			}
		case <-deadline:
			t.Fatalf("no %s event within 3 s", typ)
		}
	}
}

// A report pushed with the company key reaches the company's open dashboard within a second; another company's
// dashboard never sees it; a reconnect with Last-Event-ID gets exactly what it missed.
func TestLiveStream(t *testing.T) {
	e := setup(t)
	tnA, keyA, err := e.svc.CreateTenant("Live Co", "live@a.example", "startup")
	if err != nil {
		t.Fatal(err)
	}
	_, keyB, _ := e.svc.CreateTenant("Other Co", "other@b.example", "startup")
	srv, ca := signedIn(t, e, keyA)
	_, cb := signedIn(t, e, keyB)

	open := func(c *http.Client, last string) (*http.Response, context.CancelFunc) {
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/app/api/live", nil)
		if last != "" {
			req.Header.Set("Last-Event-ID", last)
		}
		resp, err := c.Do(req)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		t.Cleanup(func() { cancel(); resp.Body.Close() })
		if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
			t.Fatalf("live: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		return resp, cancel
	}
	ra, _ := open(ca, "")
	ea := readEvents(t, ra)
	nextEvent(t, ea, "hello")
	rb, _ := open(cb, "")
	eb := readEvents(t, rb)
	nextEvent(t, eb, "hello")

	start := time.Now()
	if _, err := e.svc.StoreReport(tnA, reportJSON(t, "acme/shop", 2)); err != nil {
		t.Fatal(err)
	}
	ev := nextEvent(t, ea, "report.received")
	if time.Since(start) > time.Second || ev.data["data"].(map[string]any)["source"] != "acme/shop" {
		t.Fatalf("event %+v after %s", ev, time.Since(start))
	}
	select {
	case got := <-eb:
		if got.typ == "report.received" {
			t.Fatal("another company saw the report")
		}
	case <-time.After(300 * time.Millisecond):
	}

	// two more while nobody listens, then resume
	_, _ = e.svc.StoreReport(tnA, reportJSON(t, "acme/shop", 1))
	_, _ = e.svc.StoreReport(tnA, reportJSON(t, "acme/shop", 0))
	rr, _ := open(ca, ev.id)
	er := readEvents(t, rr)
	nextEvent(t, er, "hello")
	a, b := nextEvent(t, er, "report.received"), nextEvent(t, er, "report.received")
	if a.id <= ev.id || b.id <= a.id {
		t.Fatalf("resume ids %s %s after %s", a.id, b.id, ev.id)
	}

	// not signed in: refused
	anon := &http.Client{Transport: srv.Client().Transport} // srv.Client() carries the signed-in jar
	resp, err := anon.Get(srv.URL + "/app/api/live")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("anonymous live: %d", resp.StatusCode)
	}
}
