// Package repoconfig parses a repository's .cerberus.yml strictly: unknown
// keys and bad values are errors with line numbers, so typos never silently
// disable a check.
package repoconfig

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/fswalk"
	"github.com/Monster-yk/cerberus/internal/sca"
	"github.com/Monster-yk/cerberus/internal/scanner/secrets"
)

// Names are the accepted file names, in priority order.
var Names = []string{".cerberus.yml", ".cerberus.yaml", ".sentinel.yml"}

// MaxSize caps the file; larger files are rejected rather than parsed.
const MaxSize = 64 << 10

// Config is the whole file.
type Config struct {
	Version     int            `yaml:"version"`
	Scanners    []string       `yaml:"scanners"`
	IgnorePaths []string       `yaml:"ignore_paths"`
	Rules       Rules          `yaml:"rules"`
	Secrets     secrets.Config `yaml:"secrets"`
	Deps        sca.Config     `yaml:"deps"`
}

// Rules toggles rules by ID across all scanners.
type Rules struct {
	Disable []string `yaml:"disable"`
}

// Error is a validation failure with the file name.
type Error struct {
	File string
	Msgs []string
}

func (e *Error) Error() string { return e.File + ": " + strings.Join(e.Msgs, "; ") }

// Load reads the first config file under root. Found is false when there is none.
func Load(root string) (cfg Config, file string, found bool, err error) {
	for _, name := range Names {
		p := filepath.Join(root, name)
		st, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if !st.Mode().IsRegular() {
			return Config{}, name, true, &Error{File: name, Msgs: []string{"must be a regular file"}}
		}
		if st.Size() > MaxSize {
			return Config{}, name, true, &Error{File: name, Msgs: []string{fmt.Sprintf("larger than %d bytes", MaxSize)}}
		}
		b, err := os.ReadFile(p) //nolint:gosec // fixed names under root
		if err != nil {
			return Config{}, name, true, err
		}
		cfg, err := Parse(name, b)
		return cfg, name, true, err
	}
	return Config{}, "", false, nil
}

// KnownScanners are the scanner names a config may list.
var KnownScanners = map[string]bool{"secrets": true, "deps": true, "sast": true, "iac": true, "container": true}

// Parse decodes and validates b.
func Parse(name string, b []byte) (Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, &Error{File: name, Msgs: []string{cleanYAMLError(err)}}
	}
	var msgs []string
	if cfg.Version != 0 && cfg.Version != 1 {
		msgs = append(msgs, "version must be 1")
	}
	for _, s := range cfg.Scanners {
		if !KnownScanners[s] {
			msgs = append(msgs, fmt.Sprintf("scanners: unknown scanner %q", s))
		}
	}
	for _, p := range append(append([]string{}, cfg.IgnorePaths...), cfg.Secrets.IgnorePaths...) {
		if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
			msgs = append(msgs, fmt.Sprintf("ignore path %q must be relative and must not contain ..", p))
		}
	}
	for _, st := range cfg.Deps.Ignore {
		if st.VulnID == "" {
			msgs = append(msgs, "deps.ignore entries need an id")
		}
		if j := st.Justification; j != "" && !sca.ValidJustifications[j] {
			msgs = append(msgs, fmt.Sprintf("deps.ignore %s: unknown justification %q", st.VulnID, j))
		}
	}
	if len(msgs) > 0 {
		return Config{}, &Error{File: name, Msgs: msgs}
	}
	return cfg, nil
}

// cleanYAMLError trims yaml.v3's prefix: "yaml: unmarshal errors:\n  line 3: field x not found in type ...".
func cleanYAMLError(err error) string {
	s := strings.TrimPrefix(err.Error(), "yaml: ")
	s = strings.TrimPrefix(s, "unmarshal errors:\n")
	s = strings.Join(strings.Fields(s), " ")
	if i := strings.Index(s, " in type "); i > 0 {
		s = s[:i]
	}
	return strings.Replace(s, "not found", "is not a known setting", 1)
}

// Effective is the policy applied to one scan: database settings overlaid
// with the repository's file (the file wins, since it is reviewed in PRs).
type Effective struct {
	Scanners      map[string]bool // nil = all
	Ignore        *fswalk.Matcher
	DisabledRules map[string]bool
}

// Merge combines database settings with the file.
func Merge(dbScanners, dbIgnore []string, dbDisabled map[string]bool, file Config) Effective {
	e := Effective{DisabledRules: map[string]bool{}}
	scanners := dbScanners
	if len(file.Scanners) > 0 {
		scanners = file.Scanners
	}
	if len(scanners) > 0 {
		e.Scanners = map[string]bool{}
		for _, s := range scanners {
			e.Scanners[s] = true
		}
	}
	e.Ignore = fswalk.NewMatcher(append(append([]string{}, dbIgnore...), file.IgnorePaths...))
	for k, v := range dbDisabled {
		if v {
			e.DisabledRules[k] = true
		}
	}
	for _, r := range file.Rules.Disable {
		e.DisabledRules[r] = true
	}
	return e
}

// Filter drops findings in ignored paths or from disabled rules.
func (e Effective) Filter(fs []finding.Finding) []finding.Finding {
	out := fs[:0]
	for _, f := range fs {
		if e.DisabledRules[f.RuleID] || (f.File != "" && e.Ignore != nil && e.Ignore.MatchPath(f.File)) {
			continue
		}
		out = append(out, f)
	}
	return out
}

// ConfigFinding turns an invalid config into a finding, so the PR comment
// explains the problem instead of the scan silently using defaults.
func ConfigFinding(err error) finding.Finding {
	file := ".cerberus.yml"
	var ce *Error
	if errors.As(err, &ce) {
		file = ce.File
	}
	return finding.Finding{
		Scanner: "config", RuleID: "cerberus.config.invalid", Severity: finding.Medium,
		Title: "Invalid Cerberus configuration", File: file, StartLine: 1,
		Message:     err.Error(),
		Remediation: "Fix the listed settings. Until then this scan used the dashboard settings and ignored the file. See docs/configuration.md.",
	}
}
