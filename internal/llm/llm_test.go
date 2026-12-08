package llm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Monster-yk/cerberus/internal/finding"
)

type fakeProvider struct {
	calls  atomic.Int64
	reply  string
	prompt string
}

func (f *fakeProvider) Name() string { return "fake/1" }
func (f *fakeProvider) Complete(_ context.Context, r Request) ([]byte, error) {
	f.calls.Add(1)
	f.prompt = r.Prompt
	return []byte(f.reply), nil
}

const good = `{"summary":"User input reaches db.Query.","impact":"Read any row.","exploitability":"high","fix_steps":["Use placeholders."]}`

func TestExplainCachesAndRedacts(t *testing.T) {
	fp := &fakeProvider{reply: good}
	x := Explainer{Provider: fp, Cache: NewMemoryCache(10)}
	key := "AKIA" + "Q3MZ7R2LKX9WJ4TB"
	f := finding.Finding{Scanner: "sast", RuleID: "go.sql-injection", Title: "SQL injection", Severity: "high", File: "/home/alice/app/db.go", StartLine: 3,
		Snippet:     "db.Query(\"SELECT * FROM t WHERE id=\" + id) // owner bob@example.com, aws " + key + "\npassword = \"hunter2hunter2\"\nurl := \"postgres://u:pw@10.0.0.5/db\"",
		Fingerprint: "fp1"}
	e, err := x.Explain(context.Background(), "org1", f)
	if err != nil || e.Cached || e.Model != "fake/1" {
		t.Fatalf("%+v %v", e, err)
	}
	for _, leak := range []string{key, "hunter2", "bob@example.com", "alice", "u:pw", "10.0.0.5"} {
		if strings.Contains(fp.prompt, leak) {
			t.Errorf("prompt leaks %q:\n%s", leak, fp.prompt)
		}
	}
	e, _ = x.Explain(context.Background(), "org1", f)
	if !e.Cached || fp.calls.Load() != 1 {
		t.Errorf("not cached: %+v calls=%d", e, fp.calls.Load())
	}
	_, _ = x.Explain(context.Background(), "org2", f) // other org: own cache entry
	if fp.calls.Load() != 2 {
		t.Error("cache shared across orgs")
	}
}

func TestSecretsNeverSent(t *testing.T) {
	fp := &fakeProvider{reply: good}
	_, err := (&Explainer{Provider: fp}).Explain(context.Background(), "o", finding.Finding{Scanner: "secrets", RuleID: "aws-access-key-id"})
	if !errors.Is(err, ErrNotAllowed) || fp.calls.Load() != 0 {
		t.Fatal("secret finding sent to model")
	}
}

func TestParseExplanation(t *testing.T) {
	bad := []string{
		`not json`,
		`{"summary":"","impact":"x","exploitability":"high","fix_steps":["a"]}`,
		`{"summary":"s","impact":"x","exploitability":"extreme","fix_steps":["a"]}`,
		`{"summary":"s","impact":"x","exploitability":"low","fix_steps":[]}`,
		`{"summary":"s","impact":"x","exploitability":"low","fix_steps":["a"],"run":"rm -rf /"}`,
		`{"summary":"s","impact":"x","exploitability":"low","fix_steps":["a"],"model":"spoof"}`,
	}
	for _, b := range bad {
		if _, err := ParseExplanation([]byte(b)); err == nil {
			t.Errorf("accepted %s", b)
		}
	}
	if _, err := ParseExplanation([]byte(good)); err != nil {
		t.Error(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(ExplanationSchema, &schema); err != nil {
		t.Fatal(err)
	}
}

func TestOllama(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		if r.URL.Path != "/api/chat" || in["model"] != "m" || in["stream"] != false || in["format"] == nil {
			w.WriteHeader(400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"message": map[string]string{"role": "assistant", "content": good}})
	}))
	defer srv.Close()
	o := &Ollama{BaseURL: srv.URL, Model: "m"}
	b, err := o.Complete(context.Background(), Request{System: "s", Prompt: "p", Schema: ExplanationSchema})
	if err != nil || string(b) != good || o.Name() != "ollama/m" {
		t.Fatalf("%s %v", b, err)
	}
}

func TestRedactKeepsCode(t *testing.T) {
	in := `rows, err := db.Query("SELECT name FROM users WHERE id = " + r.URL.Query().Get("id"))`
	if Redact(in) != in {
		t.Errorf("over-redacted: %s", Redact(in))
	}
}
