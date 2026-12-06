package secrets

import (
	_ "embed"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Monster-yk/cerberus/internal/finding"
)

//go:embed rules/secrets.yaml
var defaultRules []byte

// Rule describes one kind of secret.
type Rule struct {
	ID          string   `yaml:"id"`
	Description string   `yaml:"description"`
	Regex       string   `yaml:"regex"`
	Keywords    []string `yaml:"keywords"`
	Severity    string   `yaml:"severity"`
	Entropy     float64  `yaml:"entropy"`
	CWE         string   `yaml:"cwe"`
	Remediation string   `yaml:"remediation"`
	// Generic rules yield to a specific rule that matched the same value.
	Generic bool `yaml:"generic"`

	re    *regexp.Regexp
	group int // index of the secret's capture group
}

// Validate checks a rule and compiles its regex.
func (r *Rule) Validate() error {
	var errs []error
	if r.ID == "" {
		errs = append(errs, errors.New("id is required"))
	}
	if r.Description == "" {
		errs = append(errs, errors.New("description is required"))
	}
	if !finding.ValidSeverity(r.Severity) {
		errs = append(errs, fmt.Errorf("severity %q is not valid", r.Severity))
	}
	if r.Entropy < 0 || r.Entropy > 8 {
		errs = append(errs, errors.New("entropy must be between 0 and 8"))
	}
	for i, k := range r.Keywords {
		if k == "" || k != strings.ToLower(k) {
			errs = append(errs, fmt.Errorf("keyword %d must be non-empty lowercase", i))
		}
	}
	re, err := regexp.Compile(r.Regex)
	if err != nil {
		errs = append(errs, fmt.Errorf("regex: %w", err))
	} else {
		r.re = re
		r.group = 0
		if i := re.SubexpIndex("secret"); i > 0 {
			r.group = i
		} else if re.NumSubexp() > 0 {
			r.group = 1
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("rule %q: %w", r.ID, errors.Join(errs...))
	}
	return nil
}

// ParseRules reads and validates YAML rules.
func ParseRules(b []byte) ([]*Rule, error) {
	var rules []*Rule
	if err := yaml.Unmarshal(b, &rules); err != nil {
		return nil, fmt.Errorf("parse rules: %w", err)
	}
	seen := map[string]bool{}
	var errs []error
	for _, r := range rules {
		if seen[r.ID] {
			errs = append(errs, fmt.Errorf("duplicate rule id %q", r.ID))
		}
		seen[r.ID] = true
		if err := r.Validate(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return rules, nil
}

// DefaultRules returns the embedded rule set, compiled.
func DefaultRules() []*Rule {
	rules, err := ParseRules(defaultRules)
	if err != nil {
		panic(err) // the embedded file is covered by tests
	}
	return rules
}
