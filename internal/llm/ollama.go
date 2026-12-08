package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Ollama talks to a local Ollama server (https://ollama.com): the default
// provider, because findings stay on your own machine.
type Ollama struct {
	BaseURL string // default http://127.0.0.1:11434
	Model   string // e.g. llama3.1:8b, qwen2.5-coder:7b
	HTTP    *http.Client
}

// Name implements Provider.
func (o *Ollama) Name() string { return "ollama/" + o.Model }

// Complete implements Provider using /api/chat with a JSON-schema format.
func (o *Ollama) Complete(ctx context.Context, r Request) ([]byte, error) {
	base := o.BaseURL
	if base == "" {
		base = "http://127.0.0.1:11434"
	}
	c := o.HTTP
	if c == nil {
		c = &http.Client{Timeout: 120 * time.Second}
	}
	body, err := json.Marshal(map[string]any{
		"model":  o.Model,
		"stream": false,
		"format": r.Schema,
		"messages": []map[string]string{
			{"role": "system", "content": r.System},
			{"role": "user", "content": r.Prompt},
		},
		"options": map[string]any{"temperature": 0.1},
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/chat", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ollama: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ollama: %s: %s", resp.Status, truncate(string(b), 200))
	}
	var out struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("ollama: %w", err)
	}
	return []byte(out.Message.Content), nil
}
