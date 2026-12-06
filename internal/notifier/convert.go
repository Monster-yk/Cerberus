package notifier

import "github.com/Monster-yk/cerberus/internal/finding"

func findingFromRow(scanner, rule, title, sev, file string, line, end int, snippet, msg, fix, cwe, fp string) finding.Finding {
	return finding.Finding{
		Scanner: scanner, RuleID: rule, Title: title, Severity: sev, File: file,
		StartLine: line, EndLine: end, Snippet: snippet, Message: msg,
		Remediation: fix, CWE: cwe, Fingerprint: fp,
	}
}
