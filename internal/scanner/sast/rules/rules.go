// Package rules loads SAST rules and taint models from YAML.
//
// A rule file holds a list of rules. A search rule matches a pattern formula;
// a taint rule reports flows of one or more sink kinds, with sources, sinks
// and sanitizers coming from the per-language models in models/*.yml.
// Loading is strict: unknown keys, bad patterns and duplicate ids are errors
// that name the file, the rule and the line.
package rules

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/scanner/sast/ast"
	"github.com/Monster-yk/cerberus/internal/scanner/sast/pattern"
	"github.com/Monster-yk/cerberus/internal/scanner/sast/taint"
)

// Builtin holds the rules shipped with Cerberus.
//
//go:embed js/*.yml go/*.yml models/*.yml
var Builtin embed.FS

// Mode is how a rule finds issues.
type Mode string

// Rule modes.
const (
	Search Mode = "search"
	Taint  Mode = "taint"
)

// Rule is one compiled rule.
type Rule struct {
	ID          string
	Title       string
	Message     string
	Severity    string
	CWE         string
	OWASP       string
	Remediation string
	Languages   []ast.Language
	Mode        Mode
	Kinds       []string                          // taint: sink kinds this rule reports
	Formula     map[ast.Language]*pattern.Formula // search: compiled per language
	Source      string                            // file it came from
}

// Applies reports whether the rule runs on files of language l.
func (r *Rule) Applies(l ast.Language) bool {
	for _, x := range r.Languages {
		if x == l {
			return true
		}
	}
	return false
}

// Set is a validated collection of rules plus the taint models.
type Set struct {
	Rules  []*Rule
	Models map[string]*taint.Spec // by family: js, go
	byKind map[string][]*Rule
}

// ForKind returns the taint rules reporting sink kind k.
func (s *Set) ForKind(k string) []*Rule { return s.byKind[k] }

// Get returns the rule with id, or nil.
func (s *Set) Get(id string) *Rule {
	for _, r := range s.Rules {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// LoadBuiltin loads the embedded rules.
func LoadBuiltin() (*Set, error) { return Load(Builtin) }

// MustBuiltin is LoadBuiltin for callers that cannot recover; the embedded
// rules are validated by tests, so a failure is a build bug.
func MustBuiltin() *Set {
	s, err := LoadBuiltin()
	if err != nil {
		panic(err)
	}
	return s
}

// Load reads models/*.yml and every other *.yml in fsys.
func Load(fsys fs.FS) (*Set, error) {
	s := &Set{Models: map[string]*taint.Spec{}, byKind: map[string][]*Rule{}}
	var errs []error
	var files []string
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && (strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml")) {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	seen := map[string]string{}
	for _, p := range files {
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil, err
		}
		if path.Base(path.Dir(p)) == "models" {
			if err := s.loadModel(p, b); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		rs, err := ParseRules(p, b)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, r := range rs {
			if prev, dup := seen[r.ID]; dup {
				errs = append(errs, fmt.Errorf("%s: rule %q already defined in %s", p, r.ID, prev))
				continue
			}
			seen[r.ID] = p
			s.Rules = append(s.Rules, r)
			for _, k := range r.Kinds {
				s.byKind[k] = append(s.byKind[k], r)
			}
		}
	}
	for _, r := range s.Rules {
		if r.Mode != Taint || len(errs) > 0 {
			continue
		}
		for _, fam := range families(r.Languages) {
			if s.Models[fam] == nil {
				errs = append(errs, fmt.Errorf("%s: rule %q is a taint rule but there is no %s model in models/", r.Source, r.ID, fam))
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return s, nil
}

// ---- YAML shapes ----

type ruleFile struct {
	Rules []yamlRule `yaml:"rules"`
}

type yamlRule struct {
	ID          string   `yaml:"id"`
	Title       string   `yaml:"title"`
	Message     string   `yaml:"message"`
	Severity    string   `yaml:"severity"`
	Languages   []string `yaml:"languages"`
	CWE         string   `yaml:"cwe"`
	OWASP       string   `yaml:"owasp"`
	Remediation string   `yaml:"remediation"`
	Mode        string   `yaml:"mode"`
	Kinds       []string `yaml:"kinds"`
	formulaKeys `yaml:",inline"`
}

// formulaKeys are the pattern operators; exactly one top-level operator.
type formulaKeys struct {
	Pattern          string        `yaml:"pattern"`
	PatternEither    []formulaKeys `yaml:"pattern-either"`
	Patterns         []formulaKeys `yaml:"patterns"`
	PatternNot       string        `yaml:"pattern-not"`
	PatternInside    string        `yaml:"pattern-inside"`
	PatternNotInside string        `yaml:"pattern-not-inside"`
	MetavarRegex     *mvRegex      `yaml:"metavariable-regex"`
}

type mvRegex struct {
	Metavariable string `yaml:"metavariable"`
	Regex        string `yaml:"regex"`
}

var (
	idRE     = regexp.MustCompile(`^[a-z0-9]+(\.[a-z0-9-]+)+$`)
	kindRE   = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	mvNameRE = regexp.MustCompile(`^\$[A-Z_][A-Z0-9_]*$`)
)

func strictDecode(name string, b []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %s", name, friendlyYAML(err))
	}
	return nil
}

// friendlyYAML turns yaml.v3's "field x not found in type rules.yamlRule"
// into something a rule author can act on.
func friendlyYAML(err error) string {
	msg := err.Error()
	msg = strings.TrimPrefix(msg, "yaml: ")
	re := regexp.MustCompile(`field (\S+) not found in type \S+`)
	return re.ReplaceAllString(msg, "unknown key \"$1\"")
}

// ParseRules parses and compiles one rule file.
func ParseRules(name string, b []byte) ([]*Rule, error) {
	var rf ruleFile
	if err := strictDecode(name, b, &rf); err != nil {
		return nil, err
	}
	if len(rf.Rules) == 0 {
		return nil, fmt.Errorf("%s: no rules (expected a top-level \"rules:\" list)", name)
	}
	var out []*Rule
	var errs []error
	for i, yr := range rf.Rules {
		r, err := compileRule(name, yr)
		if err != nil {
			label := yr.ID
			if label == "" {
				label = fmt.Sprintf("#%d", i+1)
			}
			errs = append(errs, fmt.Errorf("%s: rule %s: %w", name, label, err))
			continue
		}
		out = append(out, r)
	}
	return out, errors.Join(errs...)
}

func compileRule(src string, yr yamlRule) (*Rule, error) {
	var problems []string
	if !idRE.MatchString(yr.ID) {
		problems = append(problems, "id must be dotted lowercase like js.sql-injection")
	}
	if strings.TrimSpace(yr.Message) == "" {
		problems = append(problems, "message is required")
	}
	if !finding.ValidSeverity(yr.Severity) {
		problems = append(problems, fmt.Sprintf("severity %q must be one of critical, high, medium, low, info", yr.Severity))
	}
	if yr.CWE != "" && !strings.HasPrefix(yr.CWE, "CWE-") {
		problems = append(problems, "cwe must look like CWE-89")
	}
	r := &Rule{ID: yr.ID, Title: yr.Title, Message: strings.TrimSpace(yr.Message), Severity: yr.Severity, CWE: yr.CWE,
		OWASP: yr.OWASP, Remediation: strings.TrimSpace(yr.Remediation), Source: src, Formula: map[ast.Language]*pattern.Formula{}}
	if r.Title == "" {
		r.Title = r.ID
	}
	if len(yr.Languages) == 0 {
		problems = append(problems, "languages is required")
	}
	for _, l := range yr.Languages {
		lang, ok := ast.ParseLanguage(l)
		if !ok {
			problems = append(problems, fmt.Sprintf("unknown language %q (javascript, typescript, tsx, go)", l))
			continue
		}
		r.Languages = append(r.Languages, lang)
		// A JavaScript rule also covers TypeScript.
		if lang == ast.JavaScript {
			r.Languages = append(r.Languages, ast.TypeScript, ast.TSX)
		}
	}
	r.Languages = dedupe(r.Languages)

	switch yr.Mode {
	case "", "search":
		r.Mode = Search
		if len(yr.Kinds) > 0 {
			problems = append(problems, "kinds is only valid with mode: taint")
		}
		if yr.empty() {
			problems = append(problems, "a search rule needs pattern, pattern-either or patterns")
		}
	case "taint":
		r.Mode = Taint
		if !yr.empty() {
			problems = append(problems, "a taint rule takes kinds, not patterns (sources and sinks live in models/)")
		}
		if len(yr.Kinds) == 0 {
			problems = append(problems, "a taint rule needs kinds, e.g. [sql]")
		}
		for _, k := range yr.Kinds {
			if !kindRE.MatchString(k) {
				problems = append(problems, fmt.Sprintf("bad kind %q", k))
			}
		}
		r.Kinds = yr.Kinds
	default:
		problems = append(problems, fmt.Sprintf("mode %q must be search or taint", yr.Mode))
	}
	if len(problems) > 0 {
		return nil, errors.New(strings.Join(problems, "; "))
	}
	if r.Mode == Search {
		for _, l := range r.Languages {
			fm, err := yr.compile(l, true)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", l, err)
			}
			r.Formula[l] = fm
		}
	}
	return r, nil
}

func families(ls []ast.Language) []string {
	var out []string
	for _, l := range ls {
		if f := l.Family(); len(out) == 0 || out[len(out)-1] != f {
			out = append(out, f)
		}
	}
	return out
}

func dedupe(ls []ast.Language) []ast.Language {
	seen := map[ast.Language]bool{}
	var out []ast.Language
	for _, l := range ls {
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	return out
}

func (k formulaKeys) empty() bool {
	return k.Pattern == "" && k.PatternEither == nil && k.Patterns == nil && k.PatternNot == "" &&
		k.PatternInside == "" && k.PatternNotInside == "" && k.MetavarRegex == nil
}

func (k formulaKeys) count() int {
	n := 0
	for _, set := range []bool{k.Pattern != "", k.PatternEither != nil, k.Patterns != nil, k.PatternNot != "",
		k.PatternInside != "", k.PatternNotInside != "", k.MetavarRegex != nil} {
		if set {
			n++
		}
	}
	return n
}

// compile turns one operator into a Formula. top marks positions where only
// positive operators (pattern, pattern-either, patterns) are allowed.
func (k formulaKeys) compile(l ast.Language, top bool) (*pattern.Formula, error) {
	if k.count() != 1 {
		return nil, errors.New("each formula entry needs exactly one of pattern, pattern-either, patterns, pattern-not, pattern-inside, pattern-not-inside, metavariable-regex")
	}
	pat := func(src string) (*pattern.Formula, error) {
		p, err := pattern.Compile(src, l)
		if err != nil {
			return nil, err
		}
		return &pattern.Formula{Op: pattern.OpPattern, P: p}, nil
	}
	wrap := func(op pattern.Op, src string) (*pattern.Formula, error) {
		if top {
			return nil, fmt.Errorf("%s is only valid inside patterns", opName(op))
		}
		inner, err := pat(src)
		if err != nil {
			return nil, err
		}
		return &pattern.Formula{Op: op, Subs: []*pattern.Formula{inner}}, nil
	}
	switch {
	case k.Pattern != "":
		return pat(k.Pattern)
	case k.PatternEither != nil:
		f := &pattern.Formula{Op: pattern.OpEither}
		for _, s := range k.PatternEither {
			sub, err := s.compile(l, true)
			if err != nil {
				return nil, fmt.Errorf("pattern-either: %w", err)
			}
			f.Subs = append(f.Subs, sub)
		}
		return f, nil
	case k.Patterns != nil:
		f := &pattern.Formula{Op: pattern.OpAll}
		positive := false
		for _, s := range k.Patterns {
			sub, err := s.compile(l, false)
			if err != nil {
				return nil, fmt.Errorf("patterns: %w", err)
			}
			if sub.Op == pattern.OpPattern || sub.Op == pattern.OpEither || sub.Op == pattern.OpAll {
				positive = true
			}
			f.Subs = append(f.Subs, sub)
		}
		if !positive {
			return nil, errors.New("patterns needs at least one pattern or pattern-either to match on")
		}
		return f, nil
	case k.PatternNot != "":
		return wrap(pattern.OpNot, k.PatternNot)
	case k.PatternInside != "":
		return wrap(pattern.OpInside, k.PatternInside)
	case k.PatternNotInside != "":
		return wrap(pattern.OpNotInside, k.PatternNotInside)
	default:
		if top {
			return nil, errors.New("metavariable-regex is only valid inside patterns")
		}
		mv := k.MetavarRegex
		if !mvNameRE.MatchString(mv.Metavariable) {
			return nil, fmt.Errorf("metavariable-regex: %q is not a metavariable like $X", mv.Metavariable)
		}
		re, err := regexp.Compile(mv.Regex)
		if err != nil {
			return nil, fmt.Errorf("metavariable-regex: %w", err)
		}
		return &pattern.Formula{Op: pattern.OpRegex, MV: mv.Metavariable, Re: re}, nil
	}
}

func opName(op pattern.Op) string {
	switch op {
	case pattern.OpNot:
		return "pattern-not"
	case pattern.OpInside:
		return "pattern-inside"
	case pattern.OpNotInside:
		return "pattern-not-inside"
	}
	return "operator"
}

// ---- models ----

type modelFile struct {
	Language   string       `yaml:"language"`
	Sources    []modelEntry `yaml:"sources"`
	Sinks      []modelEntry `yaml:"sinks"`
	Sanitizers []modelEntry `yaml:"sanitizers"`
}

type modelEntry struct {
	Label       string   `yaml:"label"`
	Kind        string   `yaml:"kind"`
	Kinds       []string `yaml:"kinds"`
	formulaKeys `yaml:",inline"`
}

func (s *Set) loadModel(name string, b []byte) error {
	var mf modelFile
	if err := strictDecode(name, b, &mf); err != nil {
		return err
	}
	lang, ok := ast.ParseLanguage(mf.Language)
	if !ok {
		return fmt.Errorf("%s: language %q must be javascript or go", name, mf.Language)
	}
	if s.Models[lang.Family()] != nil {
		return fmt.Errorf("%s: a %s model is already loaded", name, lang.Family())
	}
	spec := &taint.Spec{}
	var errs []error
	compile := func(section string, i int, e modelEntry) *pattern.Formula {
		f, err := e.compile(lang, true)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %s[%d]: %w", name, section, i, err))
		}
		return f
	}
	for i, e := range mf.Sources {
		if f := compile("sources", i, e); f != nil {
			spec.Sources = append(spec.Sources, taint.Source{F: f, Label: e.Label})
		}
	}
	for i, e := range mf.Sinks {
		if !kindRE.MatchString(e.Kind) {
			errs = append(errs, fmt.Errorf("%s: sinks[%d]: kind is required (sql, cmd, xss, ...)", name, i))
			continue
		}
		if f := compile("sinks", i, e); f != nil {
			spec.Sinks = append(spec.Sinks, taint.Sink{F: f, Kind: e.Kind})
		}
	}
	for i, e := range mf.Sanitizers {
		if f := compile("sanitizers", i, e); f != nil {
			spec.Sanitizers = append(spec.Sanitizers, taint.Sanitizer{F: f, Kinds: e.Kinds})
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	s.Models[lang.Family()] = spec
	return nil
}
