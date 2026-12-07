// Package sast is the static analysis scanner: it parses JavaScript,
// TypeScript and Go with tree-sitter, runs pattern rules per file and a
// cross-file taint analysis, and reports findings with data-flow traces.
package sast

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/fswalk"
	"github.com/Monster-yk/cerberus/internal/scanner"
	"github.com/Monster-yk/cerberus/internal/scanner/sast/ast"
	"github.com/Monster-yk/cerberus/internal/scanner/sast/pattern"
	"github.com/Monster-yk/cerberus/internal/scanner/sast/rules"
	"github.com/Monster-yk/cerberus/internal/scanner/sast/taint"
)

// Name is the scanner name used in findings and the registry.
const Name = "sast"

// Options tune a Scanner. Zero values pick defaults.
type Options struct {
	Limits      ast.Limits
	MaxFiles    int      // stop after this many source files; default 20000
	Parallelism int      // parse/match workers; default GOMAXPROCS
	Only        []string // run only these rule ids (empty = all)
	NoTaint     bool     // skip the data-flow pass
	Logger      *slog.Logger
}

// Scanner implements scanner.Scanner.
type Scanner struct {
	rules *rules.Set
	opt   Options
}

var _ scanner.Scanner = (*Scanner)(nil)

// New returns a scanner over rs (rules.MustBuiltin() for the shipped rules).
func New(rs *rules.Set, opt Options) *Scanner {
	if opt.MaxFiles <= 0 {
		opt.MaxFiles = 20000
	}
	if opt.Parallelism <= 0 {
		opt.Parallelism = runtime.GOMAXPROCS(0)
	}
	if opt.Logger == nil {
		opt.Logger = slog.New(slog.DiscardHandler)
	}
	return &Scanner{rules: rs, opt: opt}
}

// Name implements scanner.Scanner.
func (s *Scanner) Name() string { return Name }

// Source is one file to analyse.
type Source struct {
	Path string // slash-separated, relative to the repository root
	Src  []byte
}

// Stats describes one run.
type Stats struct {
	Files   int
	Skipped int // too large, too deep, timed out, or the parser panicked
	Errors  []string
}

// Scan implements scanner.Scanner by walking in.Dir.
func (s *Scanner) Scan(ctx context.Context, in scanner.Input) ([]finding.Finding, error) {
	var srcs []Source
	wo := fswalk.Options{
		MaxFileBytes: int64(nonZero(s.opt.Limits.MaxBytes, ast.DefaultLimits.MaxBytes)),
		// Test fixtures are deliberately vulnerable; scanning them is noise.
		SkipDirs: append(append([]string{}, fswalk.DefaultSkipDirs...), "testdata", "__fixtures__", "__mocks__"),
	}
	err := fswalk.Walk(ctx, in.Dir, wo, func(f fswalk.File) error {
		if _, ok := ast.Detect(f.Rel); !ok {
			return nil
		}
		if len(srcs) >= s.opt.MaxFiles {
			return nil
		}
		b, err := os.ReadFile(f.Path)
		if err != nil {
			return nil //nolint:nilerr // unreadable files are skipped, not fatal
		}
		srcs = append(srcs, Source{Path: f.Rel, Src: b})
		return nil
	})
	if err != nil {
		return nil, err
	}
	fs, st, err := s.ScanSources(ctx, srcs)
	if err == nil && st.Skipped > 0 {
		s.opt.Logger.Warn("sast skipped files", "repo", in.Repo, "skipped", st.Skipped, "first", first(st.Errors))
	}
	return fs, err
}

func first(ss []string) string {
	if len(ss) == 0 {
		return ""
	}
	return ss[0]
}

func nonZero(a, b int) int {
	if a > 0 {
		return a
	}
	return b
}

// ScanSources analyses in-memory files; the CLI, rule tests and the
// playground use it directly.
func (s *Scanner) ScanSources(ctx context.Context, srcs []Source) ([]finding.Finding, Stats, error) {
	var st Stats
	files := make([]*ast.File, len(srcs))
	errs := make([]string, len(srcs))

	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < s.opt.Parallelism; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				files[i], errs[i] = parseOne(ctx, srcs[i], s.opt.Limits)
			}
		}()
	}
	for i := range srcs {
		if ctx.Err() != nil {
			break
		}
		lang, ok := ast.Detect(srcs[i].Path)
		if !ok || !s.anyRuleFor(lang) {
			continue
		}
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	defer func() {
		for _, f := range files {
			if f != nil {
				f.Close()
			}
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, st, err
	}

	var parsed []*ast.File
	for i, f := range files {
		if errs[i] != "" {
			st.Skipped++
			st.Errors = append(st.Errors, errs[i])
		}
		if f != nil {
			parsed = append(parsed, f)
		}
	}
	st.Files = len(parsed)

	// Pattern rules, per file in parallel.
	results := make([][]finding.Finding, len(parsed))
	idx := make(chan int)
	var mu sync.Mutex
	for w := 0; w < s.opt.Parallelism; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range idx {
				out, err := s.searchFile(parsed[i])
				if err != "" {
					mu.Lock()
					st.Errors = append(st.Errors, err)
					mu.Unlock()
				}
				results[i] = out
			}
		}()
	}
	for i := range parsed {
		idx <- i
	}
	close(idx)
	wg.Wait()

	var out []finding.Finding
	for _, r := range results {
		out = append(out, r...)
	}
	if !s.opt.NoTaint {
		tf, err := s.taintPass(parsed)
		if err != "" {
			st.Errors = append(st.Errors, err)
		}
		out = append(out, tf...)
	}
	out = suppress(parsed, out)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.StartLine != b.StartLine {
			return a.StartLine < b.StartLine
		}
		return a.RuleID < b.RuleID
	})
	finding.AssignFingerprints(out)
	return out, st, nil
}

func (s *Scanner) enabled(r *rules.Rule) bool {
	if len(s.opt.Only) == 0 {
		return true
	}
	for _, id := range s.opt.Only {
		if id == r.ID {
			return true
		}
	}
	return false
}

func (s *Scanner) anyRuleFor(l ast.Language) bool {
	for _, r := range s.rules.Rules {
		if r.Applies(l) && s.enabled(r) {
			return true
		}
	}
	return false
}

// parseOne parses a file; a parser panic or limit hit skips the file.
func parseOne(ctx context.Context, src Source, lim ast.Limits) (f *ast.File, errMsg string) {
	defer func() {
		if r := recover(); r != nil {
			f, errMsg = nil, fmt.Sprintf("%s: parser panic: %v", src.Path, r)
		}
	}()
	lang, _ := ast.Detect(src.Path)
	f, err := ast.Parse(ctx, src.Path, lang, src.Src, lim)
	if err != nil {
		return nil, fmt.Sprintf("%s: %v", src.Path, err)
	}
	return f, ""
}

func (s *Scanner) searchFile(f *ast.File) (out []finding.Finding, errMsg string) {
	defer func() {
		if r := recover(); r != nil {
			out, errMsg = nil, fmt.Sprintf("%s: rule panic: %v\n%s", f.Path, r, debug.Stack())
		}
	}()
	al := pattern.FileAliases(f)
	for _, r := range s.rules.Rules {
		if r.Mode != rules.Search || !r.Applies(f.Lang) || !s.enabled(r) {
			continue
		}
		fm := r.Formula[f.Lang]
		seen := map[[2]int]bool{}
		for _, m := range fm.Eval(f, al) {
			k := [2]int{m.Node.StartByte, m.Node.EndByte}
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, newFinding(r, f, m.Node, m.Bindings, nil))
		}
	}
	return out, ""
}

func (s *Scanner) taintPass(files []*ast.File) (out []finding.Finding, errMsg string) {
	defer func() {
		if r := recover(); r != nil {
			out, errMsg = nil, fmt.Sprintf("taint analysis panic: %v\n%s", r, debug.Stack())
		}
	}()
	needed := false
	for _, r := range s.rules.Rules {
		if r.Mode == rules.Taint && s.enabled(r) {
			needed = true
		}
	}
	if !needed {
		return nil, ""
	}
	for _, tf := range taint.NewProject(s.rules.Models, files).Run() {
		for _, r := range s.rules.ForKind(tf.Kind) {
			if !r.Applies(tf.File.Lang) || !s.enabled(r) {
				continue
			}
			tr := make([]finding.TraceStep, len(tf.Trace))
			for i, st := range tf.Trace {
				tr[i] = finding.TraceStep{File: st.File, Line: st.Line, Col: st.Col, Kind: st.Kind, Snippet: st.Snippet}
			}
			out = append(out, newFinding(r, tf.File, tf.Sink, nil, tr))
		}
	}
	return out, ""
}

var mvRef = regexp.MustCompile(`\$[A-Z_][A-Z0-9_]*`)

func newFinding(r *rules.Rule, f *ast.File, n *ast.Node, b map[string]*ast.Node, tr []finding.TraceStep) finding.Finding {
	msg := mvRef.ReplaceAllStringFunc(r.Message, func(v string) string {
		if x, ok := b[v]; ok {
			return clip(x.Text(), 60)
		}
		return v
	})
	return finding.Finding{
		Scanner: Name, RuleID: r.ID, Title: r.Title, Severity: r.Severity, File: f.Path,
		StartLine: n.Start.Line, EndLine: n.End.Line, Snippet: line(f.Src, n.Start.Line-1),
		Message: msg, Remediation: r.Remediation, CWE: r.CWE, Trace: tr,
	}
}

func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// line returns row (0-based) of src, trimmed and capped.
func line(src []byte, row int) string {
	lines := strings.SplitN(string(src), "\n", row+2)
	if row >= len(lines) {
		return ""
	}
	return clip(lines[row], 200)
}

// ignoreRE matches suppression comments:
//
//	cerberus-ignore              all rules
//	cerberus-ignore: id1, id2    only these rules
var ignoreRE = regexp.MustCompile(`cerberus-ignore(?::\s*([\w.,\s-]+))?`)

// suppress drops findings whose line, or the line above, carries a
// cerberus-ignore comment naming the rule (or no rule). The scanner never
// treats suppressions as trusted for anything else; they are visible in code
// review like any other change.
func suppress(files []*ast.File, fs []finding.Finding) []finding.Finding {
	src := map[string][]string{}
	for _, f := range files {
		if strings.Contains(string(f.Src), "cerberus-ignore") {
			src[f.Path] = strings.Split(string(f.Src), "\n")
		}
	}
	if len(src) == 0 {
		return fs
	}
	at := func(file string, ln int, rule string) bool {
		lines, ok := src[file]
		return ok && (ignored(lines, ln-1, rule) || ignored(lines, ln-2, rule))
	}
	out := fs[:0]
	for _, f := range fs {
		if at(f.File, f.StartLine, f.RuleID) {
			continue
		}
		// A data-flow finding can also be silenced where the data enters
		// the sink, which may be in another file.
		if n := len(f.Trace); n > 0 && at(f.Trace[n-1].File, f.Trace[n-1].Line, f.RuleID) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func ignored(lines []string, row int, rule string) bool {
	if row < 0 || row >= len(lines) {
		return false
	}
	m := ignoreRE.FindStringSubmatch(lines[row])
	if m == nil {
		return false
	}
	if strings.TrimSpace(m[1]) == "" {
		return true
	}
	for _, id := range strings.FieldsFunc(m[1], func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		if id == rule {
			return true
		}
	}
	return false
}
