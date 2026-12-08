# Block a PR that introduces a high or critical secret.
package cerberus.builtin.secrets

import rego.v1

deny contains v if {
	some f in input.findings
	f.scanner == "secrets"
	f.is_new
	f.severity in {"critical", "high"}
	f.status == "open"
	v := {
		"policy": "no-new-secrets",
		"message": sprintf("New %s secret %s in %s:%d", [f.severity, f.rule_id, f.file, f.line]),
		"severity": f.severity,
		"fingerprint": f.fingerprint,
	}
}
