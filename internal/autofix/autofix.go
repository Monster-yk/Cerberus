// Package autofix proposes code changes for findings: dependency bumps
// (manifest edits) and template fixes for a few rules whose fix is
// mechanical. It never commits to a default branch: fixes go to a new
// branch and a pull request a human reviews.
package autofix

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/Monster-yk/cerberus/internal/finding"
)

// Edit replaces one file's content.
type Edit struct {
	Path string
	Old  []byte
	New  []byte
}

// Fix is a proposed change.
type Fix struct {
	Title       string
	Description string
	Edits       []Edit
}

// ErrNoFix means there is no mechanical fix.
var ErrNoFix = errors.New("autofix: no automatic fix for this finding")

// Bump describes a dependency upgrade.
type Bump struct {
	Ecosystem string // Go, npm, PyPI
	Name      string
	From, To  string
}

// BumpManifest edits a manifest (go.mod, package.json, requirements*.txt,
// pyproject is not supported) so it requires b.To. Lockfiles are left for
// the package manager: the PR description says which command to run.
func BumpManifest(path string, content []byte, b Bump) ([]byte, error) {
	if b.To == "" {
		return nil, ErrNoFix
	}
	base := path[strings.LastIndex(path, "/")+1:]
	switch {
	case b.Ecosystem == "Go" && base == "go.mod":
		return bumpGoMod(content, b)
	case b.Ecosystem == "npm" && base == "package.json":
		return bumpPackageJSON(content, b)
	case b.Ecosystem == "PyPI" && strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
		return bumpRequirements(content, b)
	}
	return nil, fmt.Errorf("%w: %s manifest %s", ErrNoFix, b.Ecosystem, base)
}

func bumpGoMod(content []byte, b Bump) ([]byte, error) {
	to := b.To
	if !strings.HasPrefix(to, "v") {
		to = "v" + to
	}
	re := regexp.MustCompile(`(?m)^(\s*(?:require\s+)?` + regexp.QuoteMeta(b.Name) + `\s+)v[^\s/]+`)
	if !re.Match(content) {
		return nil, fmt.Errorf("%w: %s not required directly in go.mod (bump the parent module, or add a require line)", ErrNoFix, b.Name)
	}
	return re.ReplaceAll(content, []byte("${1}"+to)), nil
}

func bumpPackageJSON(content []byte, b Bump) ([]byte, error) {
	// Edit the text, not a re-marshalled object, to keep formatting and
	// key order. Validate the result parses.
	re := regexp.MustCompile(`("` + regexp.QuoteMeta(b.Name) + `"\s*:\s*")([~^>=<]*)([^"]+)(")`)
	if !re.Match(content) {
		return nil, fmt.Errorf("%w: %s is not a direct dependency in package.json (use an overrides entry)", ErrNoFix, b.Name)
	}
	out := re.ReplaceAllFunc(content, func(m []byte) []byte {
		sm := re.FindSubmatch(m)
		prefix := string(sm[2])
		if prefix == "" || strings.ContainsAny(prefix, "<>=") {
			prefix = "^"
		}
		return []byte(string(sm[1]) + prefix + b.To + string(sm[4]))
	})
	if !json.Valid(out) {
		return nil, errors.New("autofix: edited package.json is not valid JSON")
	}
	return out, nil
}

func bumpRequirements(content []byte, b Bump) ([]byte, error) {
	// PEP 503: names compare case-insensitively with -, _ and . equal.
	n := regexp.QuoteMeta(strings.ToLower(b.Name))
	n = strings.NewReplacer(`\-`, `[-_.]`, `_`, `[-_.]`, `\.`, `[-_.]`).Replace(n)
	re := regexp.MustCompile(`(?im)^(` + n + `(?:\[[^\]]*\])?[ \t]*)(==|>=|~=|<=)?[ \t]*[^\s;#]*`)
	if !re.Match(content) {
		return nil, fmt.Errorf("%w: %s not listed in this requirements file", ErrNoFix, b.Name)
	}
	return re.ReplaceAll(content, []byte("${1}=="+b.To)), nil
}

// LockfileHint is the command that refreshes the lockfile after a bump.
func LockfileHint(eco string) string {
	switch eco {
	case "Go":
		return "go mod tidy"
	case "npm":
		return "npm install (or pnpm install / yarn install)"
	case "PyPI":
		return "pip-compile / poetry lock, if you pin with a lockfile"
	}
	return ""
}

// template is a line-level rewrite for one rule.
type template struct {
	re   *regexp.Regexp
	repl string
	why  string
}

// Templates are fixes for rules whose remedy is one line. The rewrite is
// applied only on the finding's line; if it does not match, no fix.
var Templates = map[string]template{
	"go.tls-insecure-skip-verify": {regexp.MustCompile(`InsecureSkipVerify:\s*true`), "InsecureSkipVerify: false", "Turns certificate verification back on."},
	"go.weak-hash":                {regexp.MustCompile(`\b(?:md5|sha1)\.(New|Sum)\b`), "sha256.$1", "Replaces MD5/SHA-1 with SHA-256 (update the import to crypto/sha256)."},
	"go.tls-min-version":          {regexp.MustCompile(`tls\.VersionTLS1[01]\b`), "tls.VersionTLS12", "Requires TLS 1.2 or newer."},
	"js.weak-hash":                {regexp.MustCompile(`createHash\(\s*(['"])(?:md5|sha1)['"]`), "createHash(${1}sha256${1}", "Replaces MD5/SHA-1 with SHA-256."},
	"js.cookie-insecure":          {regexp.MustCompile(`secure:\s*false`), "secure: true", "Marks the cookie Secure."},
	"js.tls-reject-unauthorized":  {regexp.MustCompile(`rejectUnauthorized:\s*false`), "rejectUnauthorized: true", "Turns certificate verification back on."},
	"iac.docker.latest-tag":       {regexp.MustCompile(`:latest\b`), ":<pin-a-version>", "Replace the placeholder with a tested version or digest."},
	"iac.tf.ec2-imdsv1":           {regexp.MustCompile(`http_tokens\s*=\s*"optional"`), `http_tokens = "required"`, "Requires IMDSv2 session tokens."},
	"iac.tf.rds-public":           {regexp.MustCompile(`publicly_accessible\s*=\s*true`), "publicly_accessible = false", "Makes the database private."},
	"iac.tf.s3-public-acl":        {regexp.MustCompile(`acl\s*=\s*"public-read(-write)?"`), `acl = "private"`, "Makes the bucket private."},
	"iac.k8s.privileged":          {regexp.MustCompile(`privileged:\s*true`), "privileged: false", "Drops privileged mode."},
	"iac.k8s.host-network":        {regexp.MustCompile(`hostNetwork:\s*true`), "hostNetwork: false", "Uses the pod network."},
}

// TemplateFix applies the rule's template to the finding's line.
func TemplateFix(f finding.Finding, content []byte) (Fix, error) {
	t, ok := Templates[f.RuleID]
	if !ok {
		return Fix{}, ErrNoFix
	}
	lines := strings.SplitAfter(string(content), "\n")
	i := f.StartLine - 1
	if i < 0 || i >= len(lines) || !t.re.MatchString(lines[i]) {
		return Fix{}, fmt.Errorf("%w: line %d no longer matches", ErrNoFix, f.StartLine)
	}
	lines[i] = t.re.ReplaceAllString(lines[i], t.repl)
	return Fix{
		Title:       fmt.Sprintf("fix(%s): %s", f.RuleID, f.Title),
		Description: t.why,
		Edits:       []Edit{{Path: f.File, Old: content, New: []byte(strings.Join(lines, ""))}},
	}, nil
}

// Diff renders a minimal unified-style diff of the changed lines, for
// previews in the UI and PR bodies.
func Diff(e Edit) string {
	a := strings.Split(string(e.Old), "\n")
	b := strings.Split(string(e.New), "\n")
	var out strings.Builder
	fmt.Fprintf(&out, "--- a/%s\n+++ b/%s\n", e.Path, e.Path)
	n := max(len(a), len(b))
	for i := 0; i < n; i++ {
		var x, y string
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			fmt.Fprintf(&out, "@@ line %d @@\n", i+1)
			if i < len(a) {
				fmt.Fprintf(&out, "-%s\n", x)
			}
			if i < len(b) {
				fmt.Fprintf(&out, "+%s\n", y)
			}
		}
	}
	return out.String()
}
