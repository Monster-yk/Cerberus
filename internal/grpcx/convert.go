package grpcx

import (
	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/finding"
	findingsv1 "github.com/Monster-yk/cerberus/internal/gen/cerberus/findings/v1"
	"github.com/Monster-yk/cerberus/internal/notifier"
	"github.com/Monster-yk/cerberus/internal/report"
)

var sevToProto = map[string]findingsv1.Severity{
	finding.Info: findingsv1.Severity_SEVERITY_INFO, finding.Low: findingsv1.Severity_SEVERITY_LOW,
	finding.Medium: findingsv1.Severity_SEVERITY_MEDIUM, finding.High: findingsv1.Severity_SEVERITY_HIGH,
	finding.Critical: findingsv1.Severity_SEVERITY_CRITICAL,
}

var sevFromProto = func() map[findingsv1.Severity]string {
	m := make(map[findingsv1.Severity]string, len(sevToProto))
	for k, v := range sevToProto {
		m[v] = k
	}
	return m
}()

func toProto(s notifier.Stored) *findingsv1.Finding {
	f := s.Finding
	return &findingsv1.Finding{
		Id: s.ID.String(), Scanner: f.Scanner, RuleId: f.RuleID, Title: f.Title,
		Severity: sevToProto[f.Severity], File: f.File,
		StartLine: int32(f.StartLine), EndLine: int32(f.EndLine), //nolint:gosec // line numbers fit
		Snippet: f.Snippet, Message: f.Message, Remediation: f.Remediation, Cwe: f.CWE,
		Fingerprint: f.Fingerprint, IsNew: s.IsNew, OnChangedLine: s.OnChangedLine,
	}
}

func fromProto(p *findingsv1.Finding) finding.Finding {
	return finding.Finding{
		Scanner: p.GetScanner(), RuleID: p.GetRuleId(), Title: p.GetTitle(),
		Severity: sevFromProto[p.GetSeverity()], File: p.GetFile(),
		StartLine: int(p.GetStartLine()), EndLine: int(p.GetEndLine()),
		Snippet: p.GetSnippet(), Message: p.GetMessage(), Remediation: p.GetRemediation(),
		CWE: p.GetCwe(), Fingerprint: p.GetFingerprint(),
	}
}

func storedFromProto(p *findingsv1.Finding) (notifier.Stored, error) {
	id, err := uuid.Parse(p.GetId())
	if err != nil {
		return notifier.Stored{}, err
	}
	return notifier.Stored{ID: id, Item: report.Item{
		Finding: fromProto(p), IsNew: p.GetIsNew(), OnChangedLine: p.GetOnChangedLine(),
	}}, nil
}
