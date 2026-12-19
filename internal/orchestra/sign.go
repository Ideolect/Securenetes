package orchestra

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	RequestAgentHeader = "X-Sn-Agent-Id"
	RequestTimeHeader  = "X-Sn-Time"
	RequestNonceHeader = "X-Sn-Nonce"
	RequestSigHeader   = "X-Sn-Signature"
)

var nonceRe = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// ServerKey stores an Ed25519 private key. PublicKey and Seed do not return private key material in errors.
type ServerKey struct {
	Private ed25519.PrivateKey
}

func (k ServerKey) PublicKey() ed25519.PublicKey {
	if !validPrivateKey(k.Private) {
		return nil
	}
	return k.Private.Public().(ed25519.PublicKey)
}

func validPrivateKey(key ed25519.PrivateKey) bool {
	return len(key) == ed25519.PrivateKeySize &&
		bytes.Equal(key, ed25519.NewKeyFromSeed(key[:ed25519.SeedSize]))
}

// LoadOrCreateServerKey atomically creates a 0600 server key or opens an existing one fail closed.
func LoadOrCreateServerKey(path string) (ServerKey, error) {
	if path == "" {
		return ServerKey{}, refuse(400, "SOLUTION: set a path for the orchestration server key")
	}
	f, err := os.Open(path)
	if err == nil {
		info, statErr := f.Stat()
		if statErr != nil {
			return ServerKey{}, errors.Join(
				refuse(500, "SOLUTION: inspect the orchestration server key permissions"), f.Close())
		}
		if info.Mode().Perm()&0o077 != 0 {
			return ServerKey{}, errors.Join(refuse(403, "SOLUTION: chmod 600 %s", path), f.Close())
		}
		b, readErr := io.ReadAll(io.LimitReader(f, ed25519.PrivateKeySize+1))
		closeErr := f.Close()
		if readErr != nil {
			return ServerKey{}, fmt.Errorf("read orchestration server key: %w", readErr)
		}
		if closeErr != nil {
			return ServerKey{}, fmt.Errorf("close orchestration server key: %w", closeErr)
		}
		priv, err := privateKeyFromBytes(b)
		if err != nil {
			return ServerKey{}, err
		}
		return ServerKey{Private: priv}, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return ServerKey{}, refuse(500, "SOLUTION: inspect access to the orchestration server key")
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return ServerKey{}, fmt.Errorf("generate orchestration server key: crypto/rand failed")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return ServerKey{}, fmt.Errorf("create server key directory: %w", err)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".server-key-*")
	if err != nil {
		return ServerKey{}, fmt.Errorf("create temporary server key: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		return ServerKey{}, errors.Join(fmt.Errorf("set server key mode: %w", err), tmp.Close())
	}
	if _, err := tmp.Write(priv); err != nil {
		return ServerKey{}, errors.Join(fmt.Errorf("write server key: %w", err), tmp.Close())
	}
	if err := tmp.Sync(); err != nil {
		return ServerKey{}, errors.Join(fmt.Errorf("fsync server key: %w", err), tmp.Close())
	}
	if err := tmp.Close(); err != nil {
		return ServerKey{}, fmt.Errorf("close server key: %w", err)
	}
	// A hard link installs the completed, synced file atomically without replacing a key another
	// simultaneous server start may have installed first.
	if err := os.Link(tmpPath, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return LoadOrCreateServerKey(path)
		}
		return ServerKey{}, fmt.Errorf("install server key: %w", err)
	}
	if err := os.Remove(tmpPath); err != nil {
		return ServerKey{}, fmt.Errorf("remove temporary server key: %w", err)
	}
	df, err := os.Open(dir)
	if err != nil {
		return ServerKey{}, fmt.Errorf("open server key directory for sync: %w", err)
	}
	if err := df.Sync(); err != nil {
		return ServerKey{}, errors.Join(fmt.Errorf("fsync server key directory: %w", err), df.Close())
	}
	if err := df.Close(); err != nil {
		return ServerKey{}, fmt.Errorf("close server key directory: %w", err)
	}
	return ServerKey{Private: priv}, nil
}

// LoadNextServerKey loads the optional rotation key named by SN_ORCH_KEY_NEXT.
// An unset variable means rotation is not in progress; the current key must always be supplied explicitly.
func LoadNextServerKey(current ServerKey) (*ServerKey, error) {
	if !validPrivateKey(current.Private) {
		return nil, refuse(400, "SOLUTION: the current orchestration server key is invalid")
	}
	path := os.Getenv("SN_ORCH_KEY_NEXT")
	if path == "" {
		return nil, nil
	}
	next, err := LoadOrCreateServerKey(path)
	if err != nil {
		return nil, err
	}
	if current.PublicKey().Equal(next.PublicKey()) {
		return nil, refuse(400, "SOLUTION: the next orchestration key must differ from the current key")
	}
	return &next, nil
}

func privateKeyFromBytes(b []byte) (ed25519.PrivateKey, error) {
	switch len(b) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(b), nil
	case ed25519.PrivateKeySize:
		priv := ed25519.PrivateKey(append([]byte(nil), b...))
		if !validPrivateKey(priv) {
			return nil, refuse(400, "SOLUTION: replace the orchestration server key; key contents are invalid")
		}
		return priv, nil
	default:
		return nil, refuse(400, "SOLUTION: replace the orchestration server key; key file has the wrong size")
	}
}

func Fingerprint(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:])
}

type Envelope struct {
	V        int      `json:"v"`
	TaskID   string   `json:"task_id"`
	RunID    string   `json:"run_id"`
	AgentID  string   `json:"agent_id"`
	Argv     []string `json:"argv"`
	TimeoutS int64    `json:"timeout_s"`
	NotAfter int64    `json:"not_after"`
	Nonce    string   `json:"nonce"`
}

type SignedEnvelope struct {
	Envelope
	Signature string `json:"signature"`
}

func canonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func SignEnvelope(key ed25519.PrivateKey, env Envelope) (SignedEnvelope, error) {
	return SignEnvelopeAt(key, env, time.Now())
}

// SignEnvelopeAt builds a version-1 task envelope that expires five minutes after now.
// The injected clock keeps the server and signer test vectors deterministic.
func SignEnvelopeAt(key ed25519.PrivateKey, env Envelope, now time.Time) (SignedEnvelope, error) {
	if !validPrivateKey(key) {
		return SignedEnvelope{}, refuse(400, "SOLUTION: the orchestration signing key is invalid")
	}
	if env.TaskID == "" || env.RunID == "" || env.AgentID == "" || env.TimeoutS <= 0 || env.Nonce == "" {
		return SignedEnvelope{}, refuse(400, "SOLUTION: task envelope is missing a required field")
	}
	if err := CheckArgv(env.Argv); err != nil {
		return SignedEnvelope{}, refuse(400, "SOLUTION: reject unsafe task command")
	}
	env.V = 1
	env.NotAfter = now.Add(5 * time.Minute).Unix()
	raw, err := canonicalJSON(env)
	if err != nil {
		return SignedEnvelope{}, err
	}
	return SignedEnvelope{Envelope: env, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func VerifyEnvelope(pub ed25519.PublicKey, signed SignedEnvelope, selfID string, now time.Time, seen func(string) bool) error {
	if len(pub) != ed25519.PublicKeySize {
		return refuse(401, "SOLUTION: the orchestration server public key is malformed")
	}
	if signed.V != 1 {
		return refuse(400, "SOLUTION: refuse unsupported envelope version")
	}
	if selfID == "" || signed.AgentID == "" || signed.AgentID != selfID {
		return refuse(400, "SOLUTION: envelope is for another agent")
	}
	if signed.NotAfter <= now.Unix() {
		return refuse(400, "SOLUTION: envelope has expired")
	}
	if signed.TaskID == "" {
		return refuse(400, "SOLUTION: envelope is missing a task id")
	}
	if signed.RunID == "" || signed.TimeoutS <= 0 || signed.Nonce == "" {
		return refuse(400, "SOLUTION: envelope is missing a required field")
	}
	if seen != nil && seen(signed.TaskID) {
		return refuse(401, "SOLUTION: task envelope was replayed")
	}
	if err := CheckArgv(signed.Argv); err != nil {
		return refuse(400, "SOLUTION: reject unsafe task command")
	}
	if len(signed.Signature) != base64.RawURLEncoding.EncodedLen(ed25519.SignatureSize) {
		return refuse(400, "SOLUTION: envelope signature is malformed")
	}
	sig, err := base64.RawURLEncoding.DecodeString(signed.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return refuse(400, "SOLUTION: envelope signature is malformed")
	}
	raw, err := canonicalJSON(signed.Envelope)
	if err != nil || !ed25519.Verify(pub, raw, sig) {
		return refuse(401, "SOLUTION: envelope signature is invalid")
	}
	return nil
}

func requestCanonical(method, path string, body []byte, now int64, nonce string) []byte {
	sum := sha256.Sum256(body)
	s := fmt.Sprintf("SN-ORCH-REQUEST-v1\n%s\n%s\n%x\n%d\n%s", method, path, sum, now, nonce)
	return []byte(s)
}

func SignRequest(key ed25519.PrivateKey, agentID, method, path string, body []byte, now time.Time, nonce string) (http.Header, error) {
	if !validPrivateKey(key) {
		return nil, refuse(400, "SOLUTION: the agent signing key is invalid")
	}
	if agentID == "" || method == "" || path == "" || strings.ContainsAny(method+path, "\x00\r\n") {
		return nil, refuse(400, "SOLUTION: agent id, method and path must be present without control characters")
	}
	if !nonceRe.MatchString(nonce) {
		return nil, refuse(400, "nonce must be 32 hexadecimal characters")
	}
	ts := now.Unix()
	sig := ed25519.Sign(key, requestCanonical(method, path, body, ts, nonce))
	h := make(http.Header)
	h.Set(RequestAgentHeader, agentID)
	h.Set(RequestTimeHeader, strconv.FormatInt(ts, 10))
	h.Set(RequestNonceHeader, nonce)
	h.Set(RequestSigHeader, base64.RawURLEncoding.EncodeToString(sig))
	return h, nil
}

func VerifyRequest(e *Engine, r *http.Request, body []byte) (Principal, error) {
	if e == nil || r == nil || r.URL == nil {
		return Principal{}, refuse(400, "SOLUTION: a complete signed agent request is required")
	}
	agentID := r.Header.Get(RequestAgentHeader)
	timeText := r.Header.Get(RequestTimeHeader)
	nonce := r.Header.Get(RequestNonceHeader)
	sigText := r.Header.Get(RequestSigHeader)
	if agentID == "" || timeText == "" || nonce == "" || sigText == "" {
		return Principal{}, refuse(401, "SOLUTION: send all four signed agent request headers")
	}
	ts, err := strconv.ParseInt(timeText, 10, 64)
	if err != nil {
		return Principal{}, refuse(401, "SOLUTION: signed request time is malformed")
	}
	now := e.Now().Unix()
	if ts < now-300 || ts > now+300 {
		return Principal{}, refuse(401, "SOLUTION: signed request time is outside the 300 second window")
	}
	if !nonceRe.MatchString(nonce) {
		return Principal{}, refuse(401, "SOLUTION: nonce must be 32 hexadecimal characters")
	}
	tenant, pub, _, err := e.agentKey(agentID)
	if err != nil {
		return Principal{}, err
	}
	if len(pub) != ed25519.PublicKeySize {
		return Principal{}, refuse(401, "SOLUTION: the enrolled agent public key is malformed")
	}
	if len(sigText) != base64.RawURLEncoding.EncodedLen(ed25519.SignatureSize) {
		return Principal{}, refuse(401, "SOLUTION: signed request signature is malformed")
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigText)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Principal{}, refuse(401, "SOLUTION: signed request signature is malformed")
	}
	if !ed25519.Verify(pub, requestCanonical(r.Method, r.URL.RequestURI(), body, ts, nonce), sig) {
		return Principal{}, refuse(401, "SOLUTION: signed agent request signature is invalid")
	}
	if err := e.useNonce(agentID, nonce, 10*time.Minute); err != nil {
		return Principal{}, err
	}
	return Principal{Tenant: tenant, Actor: "agent:" + agentID}, nil
}

func CheckServerKey(tokenFP, serverPubB64 string) error {
	if len(tokenFP) != sha256.Size*2 {
		return refuse(401, "SOLUTION: server fingerprint is malformed")
	}
	if _, err := hex.DecodeString(tokenFP); err != nil {
		return refuse(401, "SOLUTION: server fingerprint is malformed")
	}
	if len(serverPubB64) != base64.StdEncoding.EncodedLen(ed25519.PublicKeySize) &&
		len(serverPubB64) != base64.RawStdEncoding.EncodedLen(ed25519.PublicKeySize) {
		return refuse(401, "SOLUTION: server public key is malformed")
	}
	b, err := base64.StdEncoding.DecodeString(serverPubB64)
	if err != nil || len(b) != ed25519.PublicKeySize {
		b, err = base64.RawStdEncoding.DecodeString(serverPubB64)
	}
	if err != nil || len(b) != ed25519.PublicKeySize {
		return refuse(401, "SOLUTION: server public key is malformed")
	}
	if subtleCompareHex(strings.ToLower(tokenFP), Fingerprint(ed25519.PublicKey(b))) != 1 {
		return refuse(401, "SOLUTION: server public key does not match the enrolment pin")
	}
	return nil
}

func subtleCompareHex(a, b string) int {
	if len(a) != len(b) {
		return 0
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	if diff == 0 {
		return 1
	}
	return 0
}

type KeyAnnouncement struct {
	NextPublicKey string `json:"next_public_key"`
	NotBefore     int64  `json:"not_before"`
	Signature     string `json:"signature,omitempty"`
}

func SignKeyAnnouncement(current ed25519.PrivateKey, next ed25519.PublicKey, notBefore time.Time) (KeyAnnouncement, error) {
	if !validPrivateKey(current) || len(next) != ed25519.PublicKeySize {
		return KeyAnnouncement{}, refuse(400, "SOLUTION: the key-rotation signing or public key is invalid")
	}
	a := KeyAnnouncement{NextPublicKey: base64.StdEncoding.EncodeToString(next), NotBefore: notBefore.Unix()}
	raw, err := canonicalJSON(a)
	if err != nil {
		return KeyAnnouncement{}, err
	}
	a.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(current, raw))
	return a, nil
}

func VerifyKeyAnnouncement(pinned ed25519.PublicKey, a KeyAnnouncement) error {
	if len(pinned) != ed25519.PublicKeySize {
		return refuse(401, "SOLUTION: the pinned server public key is malformed")
	}
	if len(a.NextPublicKey) != base64.StdEncoding.EncodedLen(ed25519.PublicKeySize) {
		return refuse(400, "SOLUTION: announced next public key is malformed")
	}
	if len(a.Signature) != base64.RawURLEncoding.EncodedLen(ed25519.SignatureSize) {
		return refuse(401, "SOLUTION: key announcement signature is malformed")
	}
	sig, err := base64.RawURLEncoding.DecodeString(a.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return refuse(401, "SOLUTION: key announcement signature is malformed")
	}
	rawA := KeyAnnouncement{NextPublicKey: a.NextPublicKey, NotBefore: a.NotBefore}
	raw, err := canonicalJSON(rawA)
	if err != nil || !ed25519.Verify(pinned, raw, sig) {
		return refuse(401, "SOLUTION: key announcement signature is invalid")
	}
	next, err := base64.StdEncoding.DecodeString(a.NextPublicKey)
	if err != nil || len(next) != ed25519.PublicKeySize {
		return refuse(400, "SOLUTION: announced next public key is malformed")
	}
	return nil
}
