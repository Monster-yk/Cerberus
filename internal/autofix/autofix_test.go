package autofix

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/github"
	"github.com/Monster-yk/cerberus/internal/github/githubtest"
)

func TestBumpGoMod(t *testing.T) {
	in := "module x\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/net v0.17.0\n\tgolang.org/x/text v0.3.0 // indirect\n)\n\nrequire github.com/a/b v1.0.0\n"
	out, err := BumpManifest("go.mod", []byte(in), Bump{Ecosystem: "Go", Name: "golang.org/x/net", To: "0.23.0"})
	if err != nil || !strings.Contains(string(out), "golang.org/x/net v0.23.0") || !strings.Contains(string(out), "x/text v0.3.0") {
		t.Fatalf("%v\n%s", err, out)
	}
	out, err = BumpManifest("sub/go.mod", []byte(in), Bump{Ecosystem: "Go", Name: "github.com/a/b", To: "v1.2.0"})
	if err != nil || !strings.Contains(string(out), "require github.com/a/b v1.2.0") {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := BumpManifest("go.mod", []byte(in), Bump{Ecosystem: "Go", Name: "golang.org/x/crypto", To: "1"}); !errors.Is(err, ErrNoFix) {
		t.Error("indirect module should not be bumped")
	}
}

func TestBumpPackageJSON(t *testing.T) {
	in := `{
  "dependencies": {"lodash": "^4.17.15", "lodash.merge": "4.6.0"},
  "devDependencies": {"jest": "~29.0.0"}
}`
	out, err := BumpManifest("package.json", []byte(in), Bump{Ecosystem: "npm", Name: "lodash", To: "4.17.21"})
	if err != nil || !strings.Contains(string(out), `"lodash": "^4.17.21"`) || !strings.Contains(string(out), `"lodash.merge": "4.6.0"`) {
		t.Fatalf("%v\n%s", err, out)
	}
	out, _ = BumpManifest("package.json", []byte(in), Bump{Ecosystem: "npm", Name: "jest", To: "29.7.0"})
	if !strings.Contains(string(out), `"jest": "~29.7.0"`) {
		t.Error(string(out))
	}
}

func TestBumpRequirements(t *testing.T) {
	in := "Django==3.2.1\nrequests[socks]>=2.0 ; python_version > '3'\npyyaml\n"
	out, err := BumpManifest("requirements.txt", []byte(in), Bump{Ecosystem: "PyPI", Name: "django", To: "3.2.25"})
	if err != nil || !strings.HasPrefix(string(out), "Django==3.2.25\n") {
		t.Fatalf("%v %q", err, out)
	}
	out, _ = BumpManifest("requirements-dev.txt", []byte(in), Bump{Ecosystem: "PyPI", Name: "requests", To: "2.32.0"})
	if !strings.Contains(string(out), "requests[socks]==2.32.0 ; python") {
		t.Errorf("%q", out)
	}
	out, _ = BumpManifest("requirements.txt", []byte(in), Bump{Ecosystem: "PyPI", Name: "PyYAML", To: "6.0.1"})
	if !strings.Contains(string(out), "pyyaml==6.0.1") {
		t.Errorf("%q", out)
	}
}

func TestTemplateFix(t *testing.T) {
	src := "package x\n\nvar c = &tls.Config{InsecureSkipVerify: true}\n"
	f := finding.Finding{RuleID: "go.tls-insecure-skip-verify", File: "x.go", StartLine: 3, Title: "TLS verification disabled"}
	fix, err := TemplateFix(f, []byte(src))
	if err != nil || !strings.Contains(string(fix.Edits[0].New), "InsecureSkipVerify: false") {
		t.Fatalf("%v %+v", err, fix)
	}
	if d := Diff(fix.Edits[0]); !strings.Contains(d, "-var c") || !strings.Contains(d, "+var c") {
		t.Error(d)
	}
	f.StartLine = 1
	if _, err := TemplateFix(f, []byte(src)); !errors.Is(err, ErrNoFix) {
		t.Error("stale line accepted")
	}
	if _, err := TemplateFix(finding.Finding{RuleID: "go.sql-injection"}, nil); !errors.Is(err, ErrNoFix) {
		t.Error("no template expected")
	}
}

func TestOpenPR(t *testing.T) {
	gh := githubtest.New()
	defer gh.Close()
	gh.SetFile("acme/app", "main", "x.go", []byte("var c = &tls.Config{InsecureSkipVerify: true}\n"))
	client := github.NewClient(github.NewAppAuth(1, gh.Key, gh.URL, gh.Client()), gh.URL, gh.Client())
	fix, err := TemplateFix(finding.Finding{RuleID: "go.tls-insecure-skip-verify", File: "x.go", StartLine: 1, Title: "TLS"}, []byte("var c = &tls.Config{InsecureSkipVerify: true}\n"))
	if err != nil {
		t.Fatal(err)
	}
	pr, err := PRCreator{GH: client}.Open(context.Background(), 7, "acme/app", "main", fix, "Finding: x.go:1")
	if err != nil {
		t.Fatal(err)
	}
	pulls := gh.Pulls()
	if pr.Number == 0 || len(pulls) != 1 || pulls[0].Base != "main" || !strings.HasPrefix(pulls[0].Head, "cerberus/fix-") || !strings.Contains(pulls[0].Body, "```diff") {
		t.Fatalf("%+v %+v", pr, pulls)
	}
	b, _ := gh.File("acme/app", pulls[0].Head, "x.go")
	if !strings.Contains(string(b), "InsecureSkipVerify: false") {
		t.Errorf("branch content %q", b)
	}
	if main, _ := gh.File("acme/app", "main", "x.go"); strings.Contains(string(main), "false") {
		t.Error("default branch modified")
	}
	// Refuses workflow files and traversal.
	bad := Fix{Title: "x", Edits: []Edit{{Path: ".github/workflows/ci.yml"}}}
	if _, err := (PRCreator{GH: client}).Open(context.Background(), 7, "acme/app", "main", bad, ""); err == nil {
		t.Error("workflow edit allowed")
	}
	// Stale content is refused.
	gh.SetFile("acme/app", "dev", "x.go", []byte("changed\n"))
	fix.Title += " (dev)" // a different fix gets its own branch
	if _, err := (PRCreator{GH: client}).Open(context.Background(), 7, "acme/app", "dev", fix, ""); err == nil || !strings.Contains(err.Error(), "changed since") {
		t.Errorf("stale: %v", err)
	}
}

func TestServiceDepsBump(t *testing.T) {
	gh := githubtest.New()
	defer gh.Close()
	gh.SetFile("acme/web", "main", "app/package.json", []byte(`{"dependencies": {"lodash": "^4.17.15"}}`))
	client := github.NewClient(github.NewAppAuth(1, gh.Key, gh.URL, gh.Client()), gh.URL, gh.Client())
	s := Service{GH: client}
	f := finding.Finding{Scanner: "deps", RuleID: "GHSA-35jh-r3h4-6jhm", Severity: "high", File: "app/package-lock.json", StartLine: 10,
		Snippet: "lodash@4.17.15", Remediation: "Upgrade lodash to 4.17.21 or later."}
	fix, pr, err := s.Open(context.Background(), Target{Repo: "acme/web", Branch: "main", InstallationID: 3}, f)
	if err != nil || pr.Number == 0 {
		t.Fatal(err)
	}
	if !strings.Contains(string(fix.Edits[0].New), `"^4.17.21"`) || fix.Edits[0].Path != "app/package.json" {
		t.Errorf("%+v", fix)
	}
	f.Remediation = "No fixed version is published."
	if _, err := s.Compute(context.Background(), Target{Repo: "acme/web", Branch: "main", InstallationID: 3}, f); !errors.Is(err, ErrNoFix) {
		t.Error(err)
	}
}
