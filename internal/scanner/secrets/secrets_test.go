package secrets

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Monster-yk/cerberus/internal/finding"
)

var sc = New(nil)

func TestEmbeddedRulesValid(t *testing.T) {
	if len(sc.Rules()) < 10 {
		t.Fatalf("only %d rules", len(sc.Rules()))
	}
	for _, r := range sc.Rules() {
		if r.Remediation == "" || r.CWE == "" {
			t.Errorf("%s: needs remediation and CWE", r.ID)
		}
	}
}

func TestRuleValidation(t *testing.T) {
	_, err := ParseRules([]byte("- id: x\n  description: d\n  regex: '('\n  severity: nope\n  keywords: [UPPER]\n"))
	for _, want := range []string{"regex", "severity", "keyword"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want error about %s, got %v", want, err)
		}
	}
	_, err = ParseRules([]byte("- {id: a, description: d, regex: a, severity: low}\n- {id: a, description: d, regex: b, severity: low}\n"))
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate ids: %v", err)
	}
}

// TestRules is one table per rule: generated positives must fire that rule,
// and each negative must fire nothing.
func TestRules(t *testing.T) {
	negatives := map[string][]string{
		"aws-access-key-id":           {"AKIAIOSFODNN7EXAMPLE", "AKIA1234", "akiaabcdefghijklmnop"},
		"aws-secret-access-key":       {`aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"`, `aws_secret = os.Getenv("AWS_SECRET")`, `aws_secret_key = "` + strings.Repeat("a", 40) + `"`},
		"github-pat":                  {"ghp_short", "ghp_" + strings.Repeat("x", 36)},
		"github-fine-grained-pat":     {"github_pat_tooShort"},
		"github-app-token":            {"ghs_abc"},
		"gitlab-pat":                  {"glpat-short"},
		"slack-token":                 {"xoxb-", "xoxz-1234567890-abc"},
		"slack-webhook":               {"https://hooks.slack.com/services/YOUR/WEBHOOK/URL"},
		"stripe-live-key":             {"sk_" + "test_" + strings.Repeat("4eC39Hq", 1) + "LyjWDarjtT1zdp7dc", "sk_" + "live_" + strings.Repeat("x", 24)},
		"google-api-key":              {"AIza-too-short"},
		"npm-token":                   {"npm_install"},
		"sendgrid-api-key":            {"SG.short.short"},
		"private-key":                 {"-----BEGIN PUBLIC KEY-----", "-----BEGIN CERTIFICATE-----"},
		"jwt":                         {"eyJhbGciOiJIUzI1NiJ9"},
		"database-url-password":       {"postgres://user:${DB_PASSWORD}@host/db", "postgres://localhost/db", "redis://:changeme@cache:6379", "postgres://user:<password>@host/db"},
		"generic-password-assignment": {`password = "changeme123"`, `password = "password"`, `api_key = "your_api_key_here"`, `password = os.Getenv("PW")`, `token = "aaaaaaaaaaaa"`, `password: "abcdefgh"`},
	}
	g := newGen(1)
	for _, r := range sc.Rules() {
		t.Run(r.ID, func(t *testing.T) {
			for i := range 5 {
				line := g.line(r.ID)
				if got := sc.ScanLine([]byte(line)); !slices.Contains(got, r.ID) {
					t.Errorf("positive %d not detected: rules=%v line=%q", i, got, Redact(line))
				}
			}
			for _, neg := range negatives[r.ID] {
				if got := sc.ScanLine([]byte(neg)); len(got) > 0 {
					t.Errorf("negative %q fired %v", neg, got)
				}
			}
		})
	}
}

func TestEntropy(t *testing.T) {
	if e := Entropy("password"); e > 3 {
		t.Errorf("entropy(password) = %.2f, want low", e)
	}
	if e := Entropy(newGen(2).str(alnum, 40)); e < 4.5 {
		t.Errorf("random token entropy %.2f, want high", e)
	}
	if Entropy("") != 0 || Entropy("aaaa") != 0 {
		t.Error("degenerate entropy")
	}
}

func TestEntropyGate(t *testing.T) {
	if got := sc.ScanLine([]byte(`api_key = "changeme"`)); len(got) != 0 {
		t.Errorf("low-entropy assignment fired %v", got)
	}
	if got := sc.ScanLine([]byte(`api_key = "` + newGen(3).str(alnum, 40) + `"`)); !slices.Contains(got, "generic-password-assignment") {
		t.Errorf("random 40-char key not flagged: %v", got)
	}
}

func scanTree(t *testing.T, files map[string]string) Result {
	t.Helper()
	root := t.TempDir()
	for rel, body := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := sc.ScanDir(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestRedactionNeverStoresRawSecret(t *testing.T) {
	key := newGen(4).fake("github-pat")
	res := scanTree(t, map[string]string{"app/config.go": "const tok = \"" + key + "\"\n"})
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d", len(res.Findings))
	}
	f := res.Findings[0]
	blob := fmt.Sprintf("%+v", f)
	if strings.Contains(blob, key) || strings.Contains(blob, key[4:]) {
		t.Fatalf("raw secret leaked into finding: %s", blob)
	}
	if !strings.HasPrefix(f.Snippet, key[:4]+"…"+key[len(key)-2:]) || !strings.Contains(f.Snippet, "sha256:") {
		t.Fatalf("snippet = %q", f.Snippet)
	}
	if f.Severity != finding.High || f.StartLine != 1 || f.Remediation == "" || f.Fingerprint == "" {
		t.Fatalf("finding = %+v", f)
	}
}

func TestFingerprintIgnoresLineMoves(t *testing.T) {
	key := newGen(5).fake("stripe-live-key")
	a := scanTree(t, map[string]string{"pay.py": "KEY = '" + key + "'\n"})
	b := scanTree(t, map[string]string{"pay.py": "\n\n# moved\nimport os\n    KEY   =   '" + key + "'\n"})
	if a.Findings[0].Fingerprint != b.Findings[0].Fingerprint {
		t.Fatal("fingerprint changed when the line moved")
	}
}

func TestSuppressionAndPaths(t *testing.T) {
	g := newGen(6)
	res := scanTree(t, map[string]string{
		"a.go":                "x := \"" + g.fake("npm-token") + "\" // cerberus:ignore secrets rotated\n",
		"b.go":                "// cerberus:ignore secrets test fixture\nx := \"" + g.fake("npm-token") + "\"\n",
		"docs/setup.md":       "token: " + g.fake("npm-token") + "\n",
		"skip/me.txt":         g.fake("npm-token") + "\n",
		"off.txt":             g.fake("jwt") + "\n",
		".cerberus.yml":       "secrets:\n  ignore_paths: [\"skip/\"]\n  disable_rules: [jwt]\n",
		"node_modules/x/a.js": g.fake("npm-token") + "\n",
		"big/minified.min.js": g.fake("npm-token") + "\n",
	})
	if res.Suppressed != 2 {
		t.Errorf("suppressed = %d", res.Suppressed)
	}
	if len(res.Findings) != 1 || res.Findings[0].File != "docs/setup.md" || res.Findings[0].Severity != finding.Low {
		t.Fatalf("findings = %+v", res.Findings)
	}
}

func TestLongLine(t *testing.T) {
	key := newGen(7).fake("google-api-key")
	line := strings.Repeat("var a=1;", 1<<17) + "k='" + key + "';"
	res := scanTree(t, map[string]string{"bundle.js": line})
	if len(res.Findings) != 1 {
		t.Fatalf("1MB single line: findings = %d", len(res.Findings))
	}
}

func TestScanPatchFindsDeletedSecret(t *testing.T) {
	key := newGen(8).fake("aws-access-key-id")
	patch := strings.Join([]string{
		"commit 2222", "diff --git a/c.env b/c.env", "--- a/c.env", "+++ b/c.env", "@@ -1,2 +1,1 @@", " A=1", "-KEY=" + key,
		"commit 1111", "diff --git a/c.env b/c.env", "--- a/c.env", "+++ b/c.env", "@@ -1,1 +1,2 @@", " A=1", "+KEY=" + key,
		"diff --git a/d.txt b/d.txt", "--- /dev/null", "+++ b/d.txt", "@@ -0,0 +1,2 @@", "+# cerberus:ignore secrets", "+" + newGen(9).fake("npm-token"),
	}, "\n")
	res, err := sc.ScanPatch(context.Background(), strings.NewReader(patch), Config{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].File != "c.env" || res.Findings[0].StartLine != 2 || res.Suppressed != 1 {
		t.Fatalf("res = %+v", res)
	}
}

type alwaysActive struct{ calls int }

func (a *alwaysActive) Validate(context.Context, string, string) (bool, error) {
	a.calls++
	return true, nil
}

func TestValidatorUpgradesSeverity(t *testing.T) {
	v := &alwaysActive{}
	s := New(nil)
	s.Validator = v
	res, err := s.ScanPatch(context.Background(), strings.NewReader("+++ b/x\n@@ -0,0 +1 @@\n+"+newGen(10).fake("jwt")+"\n"), Config{})
	if err != nil || len(res.Findings) != 1 || res.Findings[0].Severity != finding.Critical || v.calls != 1 {
		t.Fatalf("res=%+v err=%v calls=%d", res, err, v.calls)
	}
}

func TestGitHubValidator(t *testing.T) {
	good := newGen(11).fake("github-pat")
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path == "/user" && r.Header.Get("Authorization") == "Bearer "+good {
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	v := &GitHubValidator{APIURL: srv.URL, Every: time.Millisecond}
	ctx := context.Background()
	if ok, err := v.Validate(ctx, "github-pat", good); !ok || err != nil {
		t.Fatalf("active token: %v %v", ok, err)
	}
	if ok, _ := v.Validate(ctx, "github-pat", "ghp_revoked"); ok {
		t.Fatal("revoked token reported active")
	}
	if ok, _ := v.Validate(ctx, "aws-access-key-id", good); ok || calls != 2 {
		t.Fatalf("unsupported rule should not call out (calls=%d)", calls)
	}
	_, _ = v.Validate(ctx, "github-pat", good)
	if calls != 2 {
		t.Fatal("result should be cached")
	}
}
