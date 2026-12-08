// Package agent runs an LLM attacker inside the mirror. It works on its own: no person sits with it.
//
// The agent only reaches the mirror's internal network (it runs commands in an attacker container that has
// no other network), every step and token is bounded, everything the mirror returns is untrusted data, and
// nothing it claims counts until Securenetes re-runs the attack itself and sees a planted canary.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Block is one piece of a message (Anthropic Messages API).
type Block struct {
	Type      string          `json:"type"`
	Text      string          `json:"text,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	Content   string          `json:"content,omitempty"`
	IsError   bool            `json:"is_error,omitempty"`
}

// Message is one turn.
type Message struct {
	Role    string  `json:"role"`
	Content []Block `json:"content"`
}

// Tool is a tool the model may call.
type Tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema"`
}

// Reply is the model's answer to one request.
type Reply struct {
	Content    []Block `json:"content"`
	StopReason string  `json:"stop_reason"`
	Usage      struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
}

// Model answers one step of the conversation.
type Model interface {
	Next(ctx context.Context, system string, msgs []Message, tools []Tool) (*Reply, error)
}

// Anthropic is the Claude Messages API.
type Anthropic struct {
	Key, Model, BaseURL string
	MaxTokens           int
	HTTP                *http.Client
}

// DefaultModel is used when SN_AGENT_MODEL is not set.
const DefaultModel = "claude-opus-5-5"

// FromEnv builds the model from ANTHROPIC_API_KEY (required), SN_AGENT_MODEL and ANTHROPIC_BASE_URL.
// ok is false when no key is set: the agent then simply does not run.
func FromEnv() (*Anthropic, bool) {
	key := strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY"))
	if key == "" {
		return nil, false
	}
	a := &Anthropic{Key: key, Model: os.Getenv("SN_AGENT_MODEL"), BaseURL: os.Getenv("ANTHROPIC_BASE_URL"),
		MaxTokens: 4096, HTTP: &http.Client{Timeout: 3 * time.Minute}}
	if a.Model == "" {
		a.Model = DefaultModel
	}
	if a.BaseURL == "" {
		a.BaseURL = "https://api.anthropic.com"
	}
	return a, true
}

// Next sends one request; 429 and 5xx are retried a few times with backoff.
func (a *Anthropic) Next(ctx context.Context, system string, msgs []Message, tools []Tool) (*Reply, error) {
	body, err := json.Marshal(map[string]any{"model": a.Model, "max_tokens": a.MaxTokens, "system": system,
		"messages": msgs, "tools": tools})
	if err != nil {
		return nil, err
	}
	var last error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt*attempt) * 2 * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(a.BaseURL, "/")+"/v1/messages", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("content-type", "application/json")
		req.Header.Set("x-api-key", a.Key)
		req.Header.Set("anthropic-version", "2023-06-01")
		resp, err := a.HTTP.Do(req)
		if err != nil {
			last = err
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if err != nil {
			last = err
			continue
		}
		if resp.StatusCode == 429 || resp.StatusCode >= 500 {
			last = fmt.Errorf("model API %d", resp.StatusCode)
			continue
		}
		if resp.StatusCode != 200 {
			// the key never appears in errors; the API's message does
			var e struct {
				Error struct{ Message string } `json:"error"`
			}
			_ = json.Unmarshal(raw, &e)
			return nil, fmt.Errorf("SOLUTION: check ANTHROPIC_API_KEY and SN_AGENT_MODEL (model API answered %d: %s)",
				resp.StatusCode, e.Error.Message)
		}
		var r Reply
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, fmt.Errorf("model API: %w", err)
		}
		return &r, nil
	}
	return nil, errors.Join(errors.New("model API not reachable after retries"), last)
}
