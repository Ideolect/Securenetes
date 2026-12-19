package api

import (
	"bytes"
	"testing"
)

// The GitHub App webhook gate: the HMAC signature over the raw body. A header verifies only when it is exactly
// the signature of this body under the secret; anything else is refused before the body is touched.
func FuzzWebhookSignature(f *testing.F) {
	f.Add([]byte(`{"zen":"hi"}`), "sha256=deadbeef")
	f.Add([]byte(""), "")
	f.Fuzz(func(t *testing.T, raw []byte, header string) {
		const secret = "fuzz-webhook-secret"
		good := "sha256=" + sign(secret, string(raw))
		if !validSignature(secret, good, raw) {
			t.Fatal("the correct signature was refused")
		}
		if validSignature(secret, header, raw) && header != good {
			t.Fatalf("header %q verified but is not the signature of the body", header)
		}
	})
}

// The webhook body parser: one JSON object or an error. Invalid JSON never reaches the event handler.
func FuzzWebhookBodyJSON(f *testing.F) {
	f.Add([]byte(`{"action":"opened"}`))
	f.Add([]byte("not-json"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		ev, err := parseEventJSON(raw)
		if err != nil {
			return
		}
		if ev == nil && string(bytes.TrimSpace(raw)) != "null" {
			t.Fatalf("empty event from body %q", raw)
		}
	})
}
