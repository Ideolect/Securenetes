package scanners

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
)

// MaxTargets caps the addresses (and, apart, the requests) one app's map may hold, the app's own address included.
const MaxTargets = 5000

// Where a web scanner reads the app's map. {targets}: one address per line, the app's own first, then every GET
// address a crawler found. {requests}: the same as JSON lines with each raw HTTP request, forms sent by POST
// included (the input nuclei reads with -im jsonl), so a fuzzer attacks form fields as well as query parameters.
// {seeds} is where a crawler starts: the app's own address in round 1, then the addresses the last round found.
const (
	TargetsMount  = "/sn/targets.txt"
	RequestsMount = "/sn/requests.jsonl"
	SeedsMount    = "/sn/seeds.txt"
	maxRaw        = 64 << 10 // a crawled request larger than this is left out
)

// static is what a crawler finds that no web scanner can attack (assets, media, documents).
var static = map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true, ".ico": true,
	".webp": true, ".avif": true, ".bmp": true, ".css": true, ".woff": true, ".woff2": true, ".ttf": true, ".otf": true,
	".eot": true, ".mp4": true, ".webm": true, ".mp3": true, ".wav": true, ".pdf": true, ".zip": true, ".gz": true,
	".map": true}

// crawled is one request a crawler made on the app.
type crawled struct {
	Method   string `json:"method"`
	Endpoint string `json:"endpoint"`
	Raw      string `json:"raw"`
}

// targetList is one app's map: the files the scanners read this round, and everything mapped so far.
type targetList struct {
	mu       sync.Mutex
	dir      string
	idx      int
	seeds    string // {seeds}: where this round's crawl starts ("" when the last round found nothing to start from)
	urls     string // {targets}: what this round's attacking scanners read (round 1: the whole map; later: what is new)
	requests string // {requests}: the same as raw requests
	base     *url.URL
	seenURL  map[string]bool
	seenReq  map[string]bool
	newGET   []string  // GET addresses first mapped this round: the next round's seeds
	added    int       // requests first mapped this round
	reqs     []crawled // every request mapped, in the order found (the app's own requests, to judge a heal)
}

// all is every request mapped on the app so far.
func (t *targetList) all() []crawled {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]crawled(nil), t.reqs...)
}

// targetLists makes one map per app in dir, each starting with the app's own address, so a scanner that reads
// {targets} or {requests} always has at least the app, even when no crawler ran or a crawler failed.
func targetLists(dir string, apps []App) (map[string]*targetList, error) {
	out := map[string]*targetList{}
	for i, a := range apps {
		if out[a.URL] != nil {
			continue
		}
		b, err := url.Parse(a.URL)
		if err != nil {
			return nil, err
		}
		t := &targetList{dir: dir, idx: i, base: b, seenURL: map[string]bool{}, seenReq: map[string]bool{}}
		if err := t.files(1, []string{a.URL}); err != nil {
			return nil, err
		}
		if _, err := t.add([]crawled{getRequest(b)}); err != nil {
			return nil, err
		}
		t.newGET = nil // the app's own address is where round 1 starts, never where a later round starts again
		out[a.URL] = t
	}
	return out, nil
}

// files starts a round's files: the seeds given, an empty map of what this round adds.
func (t *targetList) files(round int, seeds []string) error {
	name := func(ext string) string {
		return filepath.Join(t.dir, fmt.Sprintf("app-%d-round-%d.%s", t.idx, round, ext))
	}
	t.seeds, t.urls, t.requests = "", name("txt"), name("jsonl")
	for _, f := range []string{t.urls, t.requests} {
		if err := os.WriteFile(f, nil, 0o644); err != nil {
			return err
		}
	}
	if len(seeds) > 0 {
		t.seeds = name("seeds")
		if err := os.WriteFile(t.seeds, []byte(strings.Join(seeds, "\n")+"\n"), 0o644); err != nil {
			return err
		}
	}
	t.newGET, t.added = nil, 0
	return nil
}

// nextRound starts the next round from the GET addresses this round found; false when it found none (the app is
// mapped as far as crawling from what is known can take it).
func (t *targetList) nextRound(round int) (bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	seeds := t.newGET
	if err := t.files(round, seeds); err != nil {
		return false, err
	}
	return len(seeds) > 0, nil
}

// hasSeeds reports whether this round has somewhere to crawl from.
func (t *targetList) hasSeeds() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.seeds != ""
}

// getRequest is a plain GET of an address, as raw HTTP.
func getRequest(u *url.URL) crawled {
	return crawled{Method: "GET", Endpoint: u.String(),
		Raw: "GET " + u.RequestURI() + " HTTP/1.1\r\nHost: " + u.Host + "\r\nAccept: */*\r\n\r\n"}
}

// add appends what is not yet in the map (up to MaxTargets of each) and returns how many requests were new.
func (t *targetList) add(reqs []crawled) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var urls, lines bytes.Buffer
	n := 0
	for _, r := range reqs {
		if r.Method == "GET" && !t.seenURL[r.Endpoint] && len(t.seenURL) < MaxTargets {
			t.seenURL[r.Endpoint] = true
			t.newGET = append(t.newGET, r.Endpoint)
			urls.WriteString(r.Endpoint)
			urls.WriteByte('\n')
		}
		k := r.Method + " " + r.Endpoint + "\x00" + r.Raw
		if t.seenReq[k] || len(t.seenReq) >= MaxTargets {
			continue
		}
		t.seenReq[k] = true
		t.reqs = append(t.reqs, r)
		b, err := json.Marshal(struct {
			Request crawled `json:"request"`
		}{r})
		if err != nil {
			return n, err
		}
		lines.Write(b)
		lines.WriteByte('\n')
		n++
	}
	t.added += n
	for _, w := range []struct {
		file string
		b    []byte
	}{{t.urls, urls.Bytes()}, {t.requests, lines.Bytes()}} {
		if len(w.b) == 0 {
			continue
		}
		f, err := os.OpenFile(w.file, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			return n, err
		}
		if _, err := f.Write(w.b); err != nil {
			_ = f.Close()
			return n, err
		}
		if err := f.Close(); err != nil {
			return n, err
		}
	}
	return n, nil
}

// port is a URL's port, the scheme's default when it names none.
func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// onApp reports whether an address is on the app that was crawled: same scheme, host and port, no user info.
func onApp(u, base *url.URL) bool {
	return u.Scheme == base.Scheme && strings.EqualFold(u.Hostname(), base.Hostname()) && port(u) == port(base) &&
		u.User == nil
}

// rawFits reports whether a crawler's raw request is the request it claims: its first line names the same method
// and its Host header is the app, so nothing read from a crawl can point a scanner anywhere else.
func rawFits(raw, method string, base *url.URL) bool {
	head, _, ok := strings.Cut(raw, "\r\n\r\n")
	if !ok || len(raw) > maxRaw {
		return false
	}
	lines := strings.Split(head, "\r\n")
	if f := strings.Fields(lines[0]); len(f) != 3 || f[0] != method || !strings.HasPrefix(f[1], "/") {
		return false
	}
	for _, ln := range lines[1:] {
		if k, v, ok := strings.Cut(ln, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "host") {
			h := &url.URL{Scheme: base.Scheme, Host: strings.TrimSpace(v)}
			return strings.EqualFold(h.Hostname(), base.Hostname()) && port(h) == port(base)
		}
	}
	return false
}

// crawlRequests reads what a crawler wrote, one address per line or katana JSON lines, and keeps only requests on
// the app it crawled (a crawler that followed a link off the app never hands it to an attacking scanner): GET and
// form POST, no fragment, no static file.
func crawlRequests(raw []byte, base *url.URL) []crawled {
	var out []crawled
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		r := crawled{Method: "GET", Endpoint: line}
		if strings.HasPrefix(line, "{") {
			var k struct {
				Request crawled `json:"request"`
			}
			if json.Unmarshal([]byte(line), &k) != nil {
				continue
			}
			r = k.Request
			r.Method = strings.ToUpper(strings.TrimSpace(r.Method))
			if r.Method == "" {
				r.Method = "GET"
			}
		}
		if r.Method != "GET" && r.Method != "POST" {
			continue
		}
		u, err := url.Parse(r.Endpoint)
		if err != nil || !onApp(u, base) || static[strings.ToLower(path.Ext(u.Path))] {
			continue
		}
		u.Fragment, u.RawFragment = "", ""
		if len(u.String()) > 2048 {
			continue
		}
		if r.Raw == "" || !rawFits(r.Raw, r.Method, base) {
			if r.Method != "GET" {
				continue // a POST is only worth its body: without a raw request that fits, there is nothing to send
			}
			r = getRequest(u)
		}
		r.Endpoint = u.String()
		out = append(out, r)
	}
	return out
}
