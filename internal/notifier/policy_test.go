package notifier

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/finding"
	"github.com/Monster-yk/cerberus/internal/report"
	"github.com/Monster-yk/cerberus/internal/store"
	"github.com/Monster-yk/cerberus/internal/store/db"
)

type fakePolicyStore struct {
	mods     map[string]string
	builtins bool
	repo     string
	saved    any
}

func (f *fakePolicyStore) PolicySources(context.Context, uuid.UUID, uuid.UUID) (map[string]string, bool, string, error) {
	m := map[string]string{}
	for k, v := range f.mods {
		m[k] = v
	}
	return m, f.builtins, f.repo, nil
}

func (f *fakePolicyStore) SetScanPolicyDecision(_ context.Context, _ uuid.UUID, d any) error {
	f.saved = d
	return nil
}

func TestPoliciesDecide(t *testing.T) {
	rep := store.ScanReport{Scan: db.Scan{ID: uuid.New(), OrgID: uuid.New(), HeadRef: "feature"}, RepoFullName: "o/r"}
	secret := report.Item{Finding: finding.Finding{Scanner: "secrets", Severity: "critical", RuleID: "aws", File: "a", StartLine: 1}, IsNew: true}
	ctx := context.Background()

	fs := &fakePolicyStore{builtins: true}
	p := &Policies{Store: fs}
	d, err := p.Decide(ctx, rep, []report.Item{secret}, 3, false)
	if err != nil || d.Allow || d.Violations[0].Policy != "no-new-secrets" || fs.saved == nil {
		t.Fatalf("builtin: %+v %v", d, err)
	}

	// A repository policy can add denials...
	fs = &fakePolicyStore{repo: "package cerberus.repo\nimport rego.v1\ndeny contains \"no TODO branch\" if input.branch == \"feature\""}
	d, _ = (&Policies{Store: fs}).Decide(ctx, rep, nil, 3, false)
	if d.Allow || d.Violations[0].Message != "no TODO branch" {
		t.Fatalf("repo add: %+v", d)
	}
	// ...but a broken one fails closed instead of disabling anything.
	fs = &fakePolicyStore{builtins: true, repo: "package cerberus.repo\ndeny {"}
	d, _ = (&Policies{Store: fs}).Decide(ctx, rep, []report.Item{secret}, 3, false)
	if d.Allow || len(d.Violations) != 2 || !strings.Contains(d.Violations[1].Message+d.Violations[0].Message, "fails closed") {
		t.Fatalf("broken repo policy: %+v", d)
	}
	// Clean scan with built-ins: allowed.
	fs = &fakePolicyStore{builtins: true}
	if d, _ := (&Policies{Store: fs}).Decide(ctx, rep, nil, 3, false); !d.Allow {
		t.Fatalf("clean: %+v", d)
	}
}
