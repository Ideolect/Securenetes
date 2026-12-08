package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/internal/api"
	"github.com/mzpworkspace/securenetes/internal/report"
)

// cmdAPI runs the control plane (GitHub App webhooks, install binding, reports).
func cmdAPI(c *ctx, args []string) (int, error) {
	o, err := parse(spec{strs: map[string]string{"host": "127.0.0.1", "port": "8000"}, minPos: 1,
		usage: "securenetes api serve [--host H --port P]"}, args, nil)
	if err != nil {
		return 0, err
	}
	if o.pos[0] != "serve" {
		return 0, usageErr("the only action is `api serve`")
	}
	s, err := api.SettingsFromEnv(os.Getenv)
	if err != nil {
		return 0, refuse("set GITHUB_WEBHOOK_SECRET, SN_STATE_SECRET and SN_ADMIN_TOKEN (32+ random characters each).", err.Error())
	}
	a, err := api.New(s)
	if err != nil {
		return 0, err
	}
	defer a.Close()
	addr := o.str("host") + ":" + o.str("port")
	fmt.Fprintf(c.stdout, "Securenetes API on http://%s (put TLS in front)\n", addr)
	srv := &http.Server{Addr: addr, Handler: a.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second}
	return exitFail, srv.ListenAndServe()
}

// commentMax: GitHub's comment limit is 65536 characters.
const commentMax = 65000

func clip(body string) string {
	if len(body) <= commentMax {
		return body
	}
	cut := body[:commentMax-200]
	for len(cut) > 0 && !utf8Start(cut[len(cut)-1]) { // never split a multi-byte character
		cut = cut[:len(cut)-1]
	}
	if len(cut) > 0 {
		cut = cut[:len(cut)-1]
	}
	return cut + "\n\n_Report truncated; the full report is in the job summary._\n"
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

// ghCall is the GitHub REST call (replaced in tests).
var ghCall = func(method, url, token string, body any) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "securenetes-action")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("GitHub %s %s: HTTP %d", method, url, resp.StatusCode)
	}
	return raw, nil
}

// cmdComment creates or updates the single Securenetes comment on a pull request (no duplicates on re-runs).
// Env: GITHUB_TOKEN, GITHUB_REPOSITORY, PR_NUMBER, GITHUB_API_URL (optional).
func cmdComment(c *ctx, args []string) (int, error) {
	o, err := parse(spec{minPos: 1, usage: "securenetes comment REPORT.md"}, args, nil)
	if err != nil {
		return 0, err
	}
	res, err := comment(o.pos[0], os.Getenv)
	if err != nil {
		return 0, err
	}
	fmt.Fprintf(c.stdout, "securenetes: comment %s\n", res)
	return exitOK, nil
}

func comment(path string, env func(string) string) (string, error) {
	token, repo, pr := env("GITHUB_TOKEN"), env("GITHUB_REPOSITORY"), env("PR_NUMBER")
	if _, err := strconv.Atoi(pr); token == "" || repo == "" || err != nil {
		return "skipped (not a pull request or no token)", nil
	}
	base := strings.TrimRight(env("GITHUB_API_URL"), "/")
	if base == "" {
		base = "https://api.github.com"
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	body := clip(string(raw))
	existing := int64(0)
	for page := 1; existing == 0; page++ { // paginate: long PRs have many comments
		out, err := ghCall("GET", fmt.Sprintf("%s/repos/%s/issues/%s/comments?per_page=100&page=%d", base, repo, pr, page), token, nil)
		if err != nil {
			return "", err
		}
		var batch []struct {
			ID   int64  `json:"id"`
			Body string `json:"body"`
		}
		if err := json.Unmarshal(out, &batch); err != nil {
			return "", err
		}
		for _, cm := range batch {
			if strings.Contains(cm.Body, report.Marker) {
				existing = cm.ID
				break
			}
		}
		if len(batch) < 100 || page >= 100 {
			break
		}
	}
	if existing != 0 {
		_, err := ghCall("PATCH", fmt.Sprintf("%s/repos/%s/issues/comments/%d", base, repo, existing), token, map[string]string{"body": body})
		return "updated", err
	}
	_, err = ghCall("POST", fmt.Sprintf("%s/repos/%s/issues/%s/comments", base, repo, pr), token, map[string]string{"body": body})
	return "created", err
}
