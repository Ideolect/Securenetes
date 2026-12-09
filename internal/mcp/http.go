package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// HTTP serves the same Server over MCP's Streamable HTTP transport: one endpoint (/mcp) that takes one JSON-RPC
// message per POST and answers with application/json. No server-to-client stream (GET answers 405) and no session:
// every message stands alone, so any number of copies can run behind one address.
//
// Local (Hosted false): binds only to loopback and accepts only a browser Origin on localhost, so a web page can
// never drive the tools that read this machine's files (DNS rebinding). Hosted: the public door (HostedTools only,
// nothing that reads a file), with a per-address rate limit and a cap on calls running at once.
type HTTP struct {
	Server     *Server
	TrustProxy bool // take the client address from X-Forwarded-For when the request comes from loopback
	PerMinute  int  // calls per client address per minute (hosted); 0 = 60
	Burst      int  // calls a client may make at once before the rate applies; 0 = 20
	Busy       int  // tool calls running at once; 0 = 8 (hosted), 2 (local)
	Now        func() time.Time

	once    sync.Once
	slots   chan struct{}
	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

// MaxBody caps one request: an MCP message is small; anything larger is refused before it is read.
const MaxBody = 1 << 20

// maxClients bounds the rate-limit table; when full, idle entries are dropped first.
const maxClients = 10000

func (h *HTTP) setup() {
	h.once.Do(func() {
		h.Server.init()
		if h.PerMinute <= 0 {
			h.PerMinute = 60
		}
		if h.Burst <= 0 {
			h.Burst = 20
		}
		if h.Busy <= 0 {
			h.Busy = 2
			if h.Server.Hosted {
				h.Busy = 8
			}
		}
		if h.Now == nil {
			h.Now = time.Now
		}
		h.slots = make(chan struct{}, h.Busy)
		h.buckets = map[string]*bucket{}
	})
}

// LoopbackOnly refuses an address that is not loopback: the local server reads this machine's files, so it is
// never offered to the network.
func LoopbackOnly(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("SOLUTION: give host:port, e.g. 127.0.0.1:7777")
	}
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return errors.New("SOLUTION: bind the local server to 127.0.0.1 or localhost; it reads this machine's " +
			"files, so it is never offered to the network (the public door is `securenetes mcp --http ADDR --hosted`)")
	}
	return nil
}

func (h *HTTP) client(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); h.TrustProxy && ip != nil && ip.IsLoopback() {
		if f := r.Header.Get("X-Forwarded-For"); f != "" {
			parts := strings.Split(f, ",")
			if x := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); x != nil { // the proxy's own entry
				return x.String()
			}
		}
	}
	return host
}

// allow takes one token from the client's bucket.
func (h *HTTP) allow(who string) (bool, time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.Now()
	rate := float64(h.PerMinute) / 60 // tokens per second
	b := h.buckets[who]
	if b == nil {
		if len(h.buckets) >= maxClients {
			for k, x := range h.buckets { // drop the full (idle) buckets first
				if x.tokens+now.Sub(x.last).Seconds()*rate >= float64(h.Burst) {
					delete(h.buckets, k)
				}
			}
			if len(h.buckets) >= maxClients {
				return false, time.Minute
			}
		}
		b = &bucket{tokens: float64(h.Burst), last: now}
		h.buckets[who] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * rate
	if b.tokens > float64(h.Burst) {
		b.tokens = float64(h.Burst)
	}
	b.last = now
	if b.tokens < 1 {
		return false, time.Duration((1-b.tokens)/rate*float64(time.Second)) + time.Second
	}
	b.tokens--
	return true, 0
}

func localOrigin(o string) bool {
	u, err := url.Parse(o)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	if u.Hostname() == "localhost" {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}

func writeRPC(w http.ResponseWriter, status int, r response) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(r)
}

func rpcError(w http.ResponseWriter, status, code int, msg string) {
	writeRPC(w, status, response{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcErr{code, msg}})
}

// ServeHTTP answers /mcp and /healthz.
func (h *HTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.setup()
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	switch r.URL.Path {
	case "/healthz":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`+"\n")
		return
	case "/mcp":
	default:
		http.NotFound(w, r)
		return
	}
	if o := r.Header.Get("Origin"); o != "" && !h.Server.Hosted && !localOrigin(o) {
		rpcError(w, http.StatusForbidden, -32600, "SOLUTION: the local server answers only agents on this machine; "+
			"origin "+o+" is refused")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		rpcError(w, http.StatusMethodNotAllowed, -32600, "SOLUTION: POST one JSON-RPC message to /mcp; this server "+
			"opens no event stream")
		return
	}
	if v := r.Header.Get("MCP-Protocol-Version"); v != "" {
		known := false
		for _, p := range Protocols {
			known = known || p == v
		}
		if !known {
			rpcError(w, http.StatusBadRequest, -32600, "SOLUTION: use one of "+strings.Join(Protocols, ", ")+
				"; not "+v)
			return
		}
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "application/json") {
		rpcError(w, http.StatusUnsupportedMediaType, -32700, "SOLUTION: send Content-Type: application/json")
		return
	}
	if h.Server.Hosted {
		if ok, wait := h.allow(h.client(r)); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			rpcError(w, http.StatusTooManyRequests, -32000, "SOLUTION: slow down and retry after "+
				strconv.Itoa(int(wait.Seconds())+1)+" seconds, or run `securenetes mcp` on your machine with no limit")
			return
		}
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
	if err != nil {
		rpcError(w, http.StatusRequestEntityTooLarge, -32700, "SOLUTION: send one message under 1 MB")
		return
	}
	body = bytes.TrimSpace(body)
	if len(body) > 0 && body[0] == '[' {
		rpcError(w, http.StatusBadRequest, -32600, "SOLUTION: send one JSON-RPC message per request, not a batch")
		return
	}
	if isCall(body) {
		select {
		case h.slots <- struct{}{}:
			defer func() { <-h.slots }()
		default:
			w.Header().Set("Retry-After", "5")
			rpcError(w, http.StatusServiceUnavailable, -32000, "SOLUTION: retry in a few seconds; the server is busy "+
				"with other calls")
			return
		}
	}
	resp, ok := h.Server.handle(body)
	if !ok { // a notification or a response from the client: accepted, nothing to answer
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeRPC(w, http.StatusOK, resp)
}

// isCall: a tools/call is the only message that runs the core; only those take a slot.
func isCall(body []byte) bool {
	var m struct {
		Method string `json:"method"`
	}
	return json.Unmarshal(body, &m) == nil && m.Method == "tools/call"
}
