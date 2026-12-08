// Package policy evaluates Rego policies (Open Policy Agent) over a scan's
// results to decide whether a PR may merge.
//
// Every policy module declares `deny contains v if { ... }` where v is an
// object with at least "message". The decision is allow = no denials.
// Policies are code: user-supplied ones run with a restricted set of
// built-ins (no network, no environment, no time-dependent randomness),
// a size cap and a deadline.
package policy

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

//go:embed builtin/*.rego
var builtinFS embed.FS

// MaxModuleBytes caps one policy file.
const MaxModuleBytes = 64 << 10

// DefaultTimeout bounds one evaluation.
const DefaultTimeout = 2 * time.Second

// Input is what policies see as `input`. See docs/policy.md for the schema.
type Input struct {
	Scan     ScanInput      `json:"scan"`
	Repo     RepoInput      `json:"repo"`
	Branch   string         `json:"branch"`
	PR       PRInput        `json:"pr"`
	Findings []FindingInput `json:"findings"`
}

// ScanInput describes the scan.
type ScanInput struct {
	ID      string `json:"id"`
	Trigger string `json:"trigger"`
	Commit  string `json:"commit"`
}

// RepoInput describes the repository.
type RepoInput struct {
	FullName      string   `json:"full_name"`
	DefaultBranch string   `json:"default_branch"`
	Tags          []string `json:"tags"`
}

// PRInput describes the pull request; Number is 0 for pushes.
type PRInput struct {
	Number int    `json:"number"`
	Base   string `json:"base"`
}

// FindingInput is one finding as policies see it.
type FindingInput struct {
	Scanner     string  `json:"scanner"`
	RuleID      string  `json:"rule_id"`
	Severity    string  `json:"severity"`
	Title       string  `json:"title"`
	File        string  `json:"file"`
	Line        int     `json:"line"`
	CWE         string  `json:"cwe"`
	Fingerprint string  `json:"fingerprint"`
	IsNew       bool    `json:"is_new"`
	Status      string  `json:"status"` // open, fixed, false_positive, accepted_risk, wont_fix
	KEV         bool    `json:"kev"`
	EPSS        float64 `json:"epss"`
	RiskScore   int     `json:"risk_score"`
}

// Violation is one denial.
type Violation struct {
	Policy      string `json:"policy"`
	Message     string `json:"message"`
	Severity    string `json:"severity,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// Decision is the outcome of evaluating all policies.
type Decision struct {
	Allow      bool        `json:"allow"`
	Violations []Violation `json:"violations"`
}

// Error is a policy compile error with a position, for the editor.
type Error struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Col     int    `json:"col"`
	Message string `json:"message"`
}

func (e Error) Error() string { return fmt.Sprintf("%s:%d:%d: %s", e.File, e.Line, e.Col, e.Message) }

// CompileError holds every problem found.
type CompileError struct{ Errors []Error }

func (e *CompileError) Error() string {
	msgs := make([]string, len(e.Errors))
	for i, x := range e.Errors {
		msgs[i] = x.Error()
	}
	return strings.Join(msgs, "; ")
}

// Engine is a compiled set of policies, safe for concurrent use.
type Engine struct {
	query   rego.PreparedEvalQuery
	modules map[string]string
	timeout time.Duration
}

// deniedBuiltins can reach the network, the host, or make evaluation
// non-deterministic; user policies never get them.
var deniedBuiltins = map[string]bool{
	"http.send": true, "net.lookup_ip_addr": true, "opa.runtime": true, "rand.intn": true,
	"time.now_ns": true, "uuid.rfc4122": true, "trace": true, "io.jwt.decode_verify": true,
}

func capabilities() *ast.Capabilities {
	c := ast.CapabilitiesForThisVersion()
	keep := c.Builtins[:0]
	for _, b := range c.Builtins {
		if !deniedBuiltins[b.Name] {
			keep = append(keep, b)
		}
	}
	c.Builtins = keep
	return c
}

// Builtin returns the shipped policy modules by file name.
func Builtin() map[string]string {
	out := map[string]string{}
	_ = fs.WalkDir(builtinFS, "builtin", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := builtinFS.ReadFile(p)
			out[path.Base(p)] = string(b)
		}
		return err
	})
	return out
}

// Compile parses and type-checks modules (file name -> Rego source).
// Every module must live under package cerberus.* so policies can't
// shadow each other's data.
func Compile(ctx context.Context, modules map[string]string) (*Engine, error) {
	if len(modules) == 0 {
		return nil, errors.New("no policies")
	}
	names := make([]string, 0, len(modules))
	for n, src := range modules {
		if len(src) > MaxModuleBytes {
			return nil, &CompileError{[]Error{{File: n, Line: 1, Col: 1, Message: fmt.Sprintf("policy is larger than %d KiB", MaxModuleBytes>>10)}}}
		}
		names = append(names, n)
	}
	sort.Strings(names)

	opts := []func(*rego.Rego){
		// Collect every `deny` set under data.cerberus, at any depth.
		rego.Query(`y := [v | walk(data.cerberus, [p, d]); count(p) > 0; p[count(p) - 1] == "deny"; is_set(d); some v in d]`),
		rego.Capabilities(capabilities()),
		rego.StrictBuiltinErrors(true),
	}
	var errs []Error
	for _, n := range names {
		m, err := ast.ParseModuleWithOpts(n, modules[n], ast.ParserOptions{Capabilities: capabilities(), RegoVersion: ast.RegoV1})
		if err != nil {
			errs = append(errs, astErrors(n, err)...)
			continue
		}
		if !strings.HasPrefix(m.Package.Path.String(), "data.cerberus.") {
			errs = append(errs, Error{File: n, Line: m.Package.Location.Row, Col: m.Package.Location.Col,
				Message: "package must be under cerberus (e.g. package cerberus.myteam)"})
			continue
		}
		opts = append(opts, rego.ParsedModule(m))
	}
	if len(errs) > 0 {
		return nil, &CompileError{errs}
	}
	pq, err := rego.New(opts...).PrepareForEval(ctx)
	if err != nil {
		return nil, &CompileError{astErrors("", err)}
	}
	return &Engine{query: pq, modules: modules, timeout: DefaultTimeout}, nil
}

// Default compiles the built-in policies.
func Default(ctx context.Context) (*Engine, error) { return Compile(ctx, Builtin()) }

func astErrors(file string, err error) []Error {
	var aerrs ast.Errors
	if errors.As(err, &aerrs) {
		out := make([]Error, 0, len(aerrs))
		for _, e := range aerrs {
			x := Error{File: file, Message: e.Message}
			if e.Location != nil {
				x.Line, x.Col = e.Location.Row, e.Location.Col
				if e.Location.File != "" {
					x.File = e.Location.File
				}
			}
			out = append(out, x)
		}
		return out
	}
	return []Error{{File: file, Message: err.Error()}}
}

// Evaluate runs the policies over in.
func (e *Engine) Evaluate(ctx context.Context, in Input) (Decision, error) {
	if in.Findings == nil {
		in.Findings = []FindingInput{}
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	rs, err := e.query.Eval(ctx, rego.EvalInput(in))
	if err != nil {
		if ctx.Err() != nil {
			return Decision{}, fmt.Errorf("policy evaluation exceeded %s", e.timeout)
		}
		return Decision{}, fmt.Errorf("policy evaluation: %w", err)
	}
	d := Decision{Allow: true, Violations: []Violation{}}
	if len(rs) == 0 {
		return d, nil
	}
	list, _ := rs[0].Bindings["y"].([]any)
	for _, item := range list {
		v := toViolation(item)
		if v.Message == "" {
			continue
		}
		d.Violations = append(d.Violations, v)
	}
	sort.Slice(d.Violations, func(i, j int) bool {
		a, b := d.Violations[i], d.Violations[j]
		if a.Policy != b.Policy {
			return a.Policy < b.Policy
		}
		return a.Message < b.Message
	})
	d.Allow = len(d.Violations) == 0
	return d, nil
}

func toViolation(x any) Violation {
	switch v := x.(type) {
	case string:
		return Violation{Message: v}
	case map[string]any:
		s := func(k string) string { str, _ := v[k].(string); return str }
		return Violation{Policy: s("policy"), Message: s("message"), Severity: s("severity"), Fingerprint: s("fingerprint")}
	}
	return Violation{Message: fmt.Sprint(x)}
}

// Modules returns the policy sources the engine was built from.
func (e *Engine) Modules() map[string]string { return e.modules }
