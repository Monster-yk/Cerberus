// Package secrets finds leaked credentials in source code with regex rules,
// a keyword prefilter, entropy thresholds and placeholder filtering. Secret
// values are redacted before they leave this package.
package secrets

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"gopkg.in/yaml.v3"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/fswalk"
	"github.com/Monster-yk/cerberus/internal/scanner"
)

// Name is the scanner's registry name.
const Name = "secrets"

// SuppressMarker on a line, or on the line above, silences secret findings there.
const SuppressMarker = "cerberus:ignore secrets"

// DefaultLowSeverityPaths are where secrets are usually test fixtures or docs.
var DefaultLowSeverityPaths = []string{
	"docs/**", "**/docs/**", "testdata/**", "**/testdata/**", "tests/**", "**/tests/**", "test/**", "**/test/**",
	"fixtures/**", "**/fixtures/**", "examples/**", "*_test.go", "test_*.py", "*_test.py", "*.spec.*", "*.test.*", "*.md", "*.rst",
}

// Config is the "secrets" section of a repository's .cerberus.yml.
type Config struct {
	DisableRules     []string `yaml:"disable_rules"`
	IgnorePaths      []string `yaml:"ignore_paths"`
	LowSeverityPaths []string `yaml:"low_severity_paths"` // added to the defaults
}

// LoadConfig reads root/.cerberus.yml (or .sentinel.yml); missing is fine.
func LoadConfig(root string) (Config, error) {
	for _, name := range []string{".cerberus.yml", ".cerberus.yaml", ".sentinel.yml"} {
		b, err := os.ReadFile(filepath.Join(root, name)) //nolint:gosec // fixed names under root
		if err != nil {
			continue
		}
		var doc struct {
			Secrets Config `yaml:"secrets"`
		}
		if err := yaml.Unmarshal(b, &doc); err != nil {
			return Config{}, fmt.Errorf("%s: %w", name, err)
		}
		return doc.Secrets, nil
	}
	return Config{}, nil
}

// Validator optionally checks whether a found secret is still live.
type Validator interface {
	// Validate returns (true, nil) when the provider confirms the secret works.
	// ok=false with a nil error means "checked, not active" or "unsupported".
	Validate(ctx context.Context, ruleID, secret string) (ok bool, err error)
}

// Scanner is the secrets scanner.
type Scanner struct {
	rules     []*Rule
	pre       *prefilter
	Workers   int       // default runtime.NumCPU()
	Validator Validator // nil = no live validation (the default)
}

// New builds a scanner from rules (nil = the embedded defaults).
func New(rules []*Rule) *Scanner {
	if rules == nil {
		rules = DefaultRules()
	}
	return &Scanner{rules: rules, pre: newPrefilter(rules)}
}

// Rules returns the compiled rules.
func (s *Scanner) Rules() []*Rule { return s.rules }

// Name implements scanner.Scanner.
func (s *Scanner) Name() string { return Name }

// Scan implements scanner.Scanner.
func (s *Scanner) Scan(ctx context.Context, in scanner.Input) ([]finding.Finding, error) {
	res, err := s.ScanDir(ctx, in.Dir)
	return res.Findings, err
}

// Result is the outcome of a scan.
type Result struct {
	Findings     []finding.Finding
	Suppressed   int   // matches silenced by inline comments
	FilesScanned int   // files read
	Bytes        int64 // bytes read
}

type state struct {
	cfg      Config
	disabled map[string]bool
	low      *fswalk.Matcher
}

func (s *Scanner) newState(cfg Config) state {
	st := state{cfg: cfg, disabled: map[string]bool{}, low: fswalk.NewMatcher(append(append([]string{}, DefaultLowSeverityPaths...), cfg.LowSeverityPaths...))}
	for _, id := range cfg.DisableRules {
		st.disabled[id] = true
	}
	return st
}

var bufPool = sync.Pool{New: func() any { b := make([]byte, 64<<10); return &b }}

// ScanDir scans every eligible file under root in parallel.
func (s *Scanner) ScanDir(ctx context.Context, root string) (Result, error) {
	cfg, err := LoadConfig(root)
	if err != nil {
		return Result{}, err
	}
	st := s.newState(cfg)
	workers := s.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}

	files := make(chan fswalk.File, workers*4)
	var (
		mu         sync.Mutex
		res        Result
		suppressed atomic.Int64
		wg         sync.WaitGroup
	)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ls := newLineScanner(s)
			for f := range files {
				if ctx.Err() != nil {
					continue // drain
				}
				fs, n, err := s.scanFile(ctx, st, ls, f)
				if err != nil {
					continue // an unreadable file is not fatal
				}
				suppressed.Add(int64(n))
				mu.Lock()
				res.Findings = append(res.Findings, fs...)
				res.FilesScanned++
				res.Bytes += f.Size
				mu.Unlock()
			}
		}()
	}
	walkErr := fswalk.Walk(ctx, root, fswalk.Options{Ignore: ignoreMatcher(root, cfg)}, func(f fswalk.File) error {
		select {
		case files <- f:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	close(files)
	wg.Wait()
	if walkErr != nil {
		return Result{}, walkErr
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	res.Suppressed = int(suppressed.Load())
	s.finish(ctx, &res)
	return res, nil
}

func ignoreMatcher(root string, cfg Config) *fswalk.Matcher {
	gi := fswalk.LoadGitignore(root)
	if len(cfg.IgnorePaths) == 0 {
		return gi
	}
	return fswalk.Union(gi, fswalk.NewMatcher(cfg.IgnorePaths))
}

// finish sorts, validates (if enabled), fingerprints and strips raw values.
func (s *Scanner) finish(ctx context.Context, res *Result) {
	sort.Slice(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.StartLine < b.StartLine
	})
	finding.AssignFingerprints(res.Findings)
	_ = ctx
}

func (s *Scanner) scanFile(ctx context.Context, st state, ls *lineScanner, f fswalk.File) ([]finding.Finding, int, error) {
	fh, err := os.Open(f.Path)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = fh.Close() }()

	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	sc := bufio.NewScanner(fh)
	// Lines may be as long as the whole file (minified code); the walker caps file size.
	sc.Buffer(*bp, int(max(f.Size+1, int64(len(*bp)))))

	var (
		out        []finding.Finding
		suppressed int
		prev       []byte
		lineNo     int
	)
	lowSev := st.low.Match(f.Rel, false)
	for sc.Scan() {
		lineNo++
		line := sc.Bytes()
		ms := ls.scan(line)
		if len(ms) > 0 {
			if bytes.Contains(line, []byte(SuppressMarker)) || bytes.Contains(prev, []byte(SuppressMarker)) {
				suppressed += len(ms)
			} else {
				for _, m := range ms {
					if st.disabled[m.rule.ID] {
						continue
					}
					out = append(out, s.toFinding(ctx, m, f.Rel, lineNo, lowSev))
				}
			}
		}
		prev = append(prev[:0], line...)
	}
	return out, suppressed, sc.Err()
}

// match is a raw hit; secret never leaves this package unredacted.
type match struct {
	rule       *Rule
	secret     string
	start, end int
}

// lineScanner holds per-goroutine scratch space.
type lineScanner struct {
	s    *Scanner
	hit  []bool
	cand []int
	out  []match
}

func newLineScanner(s *Scanner) *lineScanner {
	return &lineScanner{s: s, hit: make([]bool, len(s.rules))}
}

// scan returns the secrets on one line. The result is reused on the next call.
func (ls *lineScanner) scan(line []byte) []match {
	ls.out = ls.out[:0]
	ls.cand = ls.s.pre.candidates(line, ls.hit, ls.cand)
	for _, ri := range ls.cand {
		r := ls.s.rules[ri]
		for _, idx := range r.re.FindAllSubmatchIndex(line, -1) {
			a, b := idx[2*r.group], idx[2*r.group+1]
			if a < 0 {
				continue
			}
			secret := string(line[a:b])
			if r.ID != "private-key" && isPlaceholder(secret) {
				continue
			}
			if r.Entropy > 0 && Entropy(secret) < r.Entropy {
				continue
			}
			ls.out = append(ls.out, match{rule: r, secret: secret, start: a, end: b})
		}
	}
	return ls.dropGenericOverlaps()
}

// dropGenericOverlaps removes generic hits whose value overlaps a specific hit.
func (ls *lineScanner) dropGenericOverlaps() []match {
	if len(ls.out) < 2 {
		return ls.out
	}
	kept := ls.out[:0]
	for i, m := range ls.out {
		drop := false
		if m.rule.Generic {
			for j, o := range ls.out {
				if j != i && !o.rule.Generic && m.start < o.end && o.start < m.end {
					drop = true
					break
				}
			}
		}
		if !drop {
			kept = append(kept, m)
		}
	}
	return kept
}

// ScanLine reports the rule IDs that fire on one line (for tests and fuzzing).
func (s *Scanner) ScanLine(line []byte) []string {
	ms := newLineScanner(s).scan(line)
	ids := make([]string, len(ms))
	for i, m := range ms {
		ids[i] = m.rule.ID
	}
	return ids
}

func (s *Scanner) toFinding(ctx context.Context, m match, file string, line int, lowSev bool) finding.Finding {
	sev := m.rule.Severity
	if lowSev && finding.Rank(sev) > finding.Rank(finding.Low) {
		sev = finding.Low
	}
	msg := fmt.Sprintf("%s detected (%s). The value has been redacted.", m.rule.Description, Redact(m.secret))
	if s.Validator != nil {
		if ok, err := s.Validator.Validate(ctx, m.rule.ID, m.secret); err == nil && ok {
			msg += " Verified ACTIVE with the provider: rotate it now."
			sev = finding.Critical
		}
	}
	return finding.Finding{
		Scanner:     Name,
		RuleID:      m.rule.ID,
		Title:       m.rule.Description,
		Severity:    sev,
		File:        file,
		StartLine:   line,
		EndLine:     line,
		Snippet:     Redact(m.secret),
		Message:     msg,
		Remediation: m.rule.Remediation,
		CWE:         m.rule.CWE,
	}
}

// Redact keeps the first 4 and last 2 characters plus a short SHA-256 of the
// whole value, which is enough to recognise the secret but not to use it.
func Redact(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	h := hex.EncodeToString(sum[:])[:16]
	if strings.HasPrefix(secret, "-----BEGIN") {
		return secret // a PEM header is not itself secret
	}
	if len(secret) <= 8 {
		return "**** sha256:" + h
	}
	return secret[:4] + "…" + secret[len(secret)-2:] + " sha256:" + h
}
