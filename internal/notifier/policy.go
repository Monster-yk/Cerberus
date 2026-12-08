package notifier

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/policy"
	"github.com/Monster-yk/cerberus/internal/report"
	"github.com/Monster-yk/cerberus/internal/risk"
	"github.com/Monster-yk/cerberus/internal/store"
)

// PolicyStore provides the policies for a scan and records the decision.
type PolicyStore interface {
	PolicySources(ctx context.Context, org, scanID uuid.UUID) (modules map[string]string, builtins bool, repoPolicy string, err error)
	SetScanPolicyDecision(ctx context.Context, scanID uuid.UUID, decision any) error
}

// Policies evaluates org, built-in and repository policies for a scan.
// Compiled engines are cached by source hash.
type Policies struct {
	Store PolicyStore

	mu    sync.Mutex
	cache map[string]*policy.Engine
}

func (p *Policies) engine(ctx context.Context, modules map[string]string) (*policy.Engine, error) {
	names := make([]string, 0, len(modules))
	for n := range modules {
		names = append(names, n)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		h.Write([]byte(n + "\x00" + modules[n] + "\x00"))
	}
	key := hex.EncodeToString(h.Sum(nil))
	p.mu.Lock()
	if e, ok := p.cache[key]; ok {
		p.mu.Unlock()
		return e, nil
	}
	p.mu.Unlock()
	e, err := policy.Compile(ctx, modules)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	if p.cache == nil || len(p.cache) > 256 {
		p.cache = map[string]*policy.Engine{}
	}
	p.cache[key] = e
	p.mu.Unlock()
	return e, nil
}

// Decide evaluates the policies. Org (and built-in) policies and the
// repository's policy are compiled separately: a pull request that breaks
// or edits .cerberus/policy.rego can add denials but never remove the
// org's. Invalid policies fail closed with a violation.
func (p *Policies) Decide(ctx context.Context, rep store.ScanReport, items []report.Item, pr int, haveDiff bool) (*policy.Decision, error) {
	scan := rep.Scan
	mods, builtins, repoSrc, err := p.Store.PolicySources(ctx, scan.OrgID, scan.ID)
	if err != nil {
		return nil, err
	}
	if builtins {
		for n, src := range policy.Builtin() {
			mods["builtin/"+n] = src
		}
	}
	in := policyInput(rep, items, pr, haveDiff)
	d := &policy.Decision{Allow: true, Violations: []policy.Violation{}}
	run := func(label string, m map[string]string) {
		if len(m) == 0 {
			return
		}
		e, err := p.engine(ctx, m)
		if err == nil {
			var sub policy.Decision
			if sub, err = e.Evaluate(ctx, in); err == nil {
				d.Violations = append(d.Violations, sub.Violations...)
				return
			}
		}
		d.Violations = append(d.Violations, policy.Violation{Policy: label, Severity: "high",
			Message: fmt.Sprintf("The %s could not be evaluated, so the check fails closed: %v", label, err)})
	}
	run("organisation policy", mods)
	if repoSrc != "" {
		run("repository policy (.cerberus/policy.rego)", map[string]string{"repo/policy.rego": repoSrc})
	}
	d.Allow = len(d.Violations) == 0
	if err := p.Store.SetScanPolicyDecision(ctx, scan.ID, d); err != nil {
		return d, err
	}
	return d, nil
}

func policyInput(rep store.ScanReport, items []report.Item, pr int, haveDiff bool) policy.Input {
	scan := rep.Scan
	in := policy.Input{
		Scan:   policy.ScanInput{ID: scan.ID.String(), Trigger: scan.Trigger, Commit: scan.CommitSha},
		Repo:   policy.RepoInput{FullName: rep.RepoFullName, Tags: rep.RepoTags},
		Branch: scan.HeadRef,
		PR:     policy.PRInput{Number: pr, Base: scan.BaseRef},
	}
	if in.Repo.Tags == nil {
		in.Repo.Tags = []string{}
	}
	for _, it := range items {
		sig := risk.FromFinding(it.Finding, rep.RepoTags)
		in.Findings = append(in.Findings, policy.FindingInput{
			Scanner: it.Scanner, RuleID: it.RuleID, Severity: it.Severity, Title: it.Title, File: it.File, Line: it.StartLine,
			CWE: it.CWE, Fingerprint: it.Fingerprint, IsNew: pr == 0 || it.Introduced(haveDiff), Status: "open",
			KEV: sig.KEV, EPSS: sig.EPSS, RiskScore: risk.Compute(sig).Total,
		})
	}
	return in
}
