// Package gate is the admission gate: a ValidatingAdmissionWebhook server. Kubernetes sends every create or
// update here before it is stored; Securenetes runs the rules on that object and denies it when it has a
// finding at or above the block level, or any finding of a locked rule. Kubernetes only calls webhooks over
// HTTPS: pass a cert and key (e.g. from cert-manager); plain HTTP is for local testing only.
package gate

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

// MaxBody: Kubernetes objects are capped near 1.5 MiB; leave headroom.
const MaxBody = 3 * 1024 * 1024

// LicenseLapsed is the warning when the licence expired: changes pass unchecked, never blocked by surprise.
const LicenseLapsed = "Securenetes licence expired: this change was NOT checked. Renew to turn the gate back on."

func respond(uid any, resp map[string]any) map[string]any {
	resp["uid"] = uid
	return map[string]any{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": resp}
}

// Review judges one AdmissionReview.
func Review(review map[string]any, blockLevel string, locked map[string]bool) map[string]any {
	req := k8s.Map(review["request"])
	uid := req["uid"]
	if uid == nil {
		uid = ""
	}
	obj := k8s.Map(req["object"])
	var found []rules.Finding
	if len(obj) > 0 {
		found = rules.Scan([]k8s.Doc{k8s.Doc(obj)}, nil)
	}
	var blocking []rules.Finding
	for _, f := range found {
		// cluster-scoped rules (e.g. SN015) need other objects: one object alone can't prove them, so warn only
		if r := rules.ByID[f.RuleID]; r != nil && r.Scope == "cluster" {
			continue
		}
		if rules.SeverityOrder[f.Severity] >= rules.SeverityOrder[blockLevel] || locked[f.RuleID] {
			blocking = append(blocking, f)
		}
	}
	resp := map[string]any{"allowed": len(blocking) == 0}
	if len(blocking) > 0 {
		msg := ""
		for i, f := range blocking {
			if i == 5 {
				break
			}
			if i > 0 {
				msg += "; "
			}
			msg += f.RuleID + " " + f.Detail
		}
		resp["status"] = map[string]any{"code": 403, "message": "Securenetes blocked this change: " + msg}
	} else if len(found) > 0 {
		var w []string
		for i, f := range found {
			if i == 5 {
				break
			}
			s := f.RuleID + " " + f.Detail
			if len(s) > 250 {
				s = s[:250]
			}
			w = append(w, s)
		}
		resp["warnings"] = w
	}
	return respond(uid, resp)
}

// Handler serves POST (reviews) and GET (health).
func Handler(blockLevel string, locked map[string]bool, stillValid func(time.Time) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("ok"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.ContentLength > MaxBody {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": fmt.Sprintf("request body must be 0..%d bytes", MaxBody)})
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
		var body map[string]any
		if err == nil && len(raw) <= MaxBody {
			if len(raw) == 0 {
				raw = []byte("{}")
			}
			err = json.Unmarshal(raw, &body)
		}
		if err != nil || len(raw) > MaxBody || body == nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "AdmissionReview must be a JSON object"})
			return
		}
		var out map[string]any
		if stillValid != nil && !stillValid(time.Now()) {
			uid := k8s.Map(body["request"])["uid"]
			if uid == nil {
				uid = ""
			}
			out = respond(uid, map[string]any{"allowed": true, "warnings": []string{LicenseLapsed}})
		} else {
			out = Review(body, blockLevel, locked)
		}
		_ = json.NewEncoder(w).Encode(out)
	})
}

// Serve runs the gate (HTTPS when cert and key are given).
func Serve(addr, cert, key string, h http.Handler) error {
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 30 * time.Second}
	if cert != "" && key != "" {
		return srv.ListenAndServeTLS(cert, key)
	}
	return srv.ListenAndServe()
}
