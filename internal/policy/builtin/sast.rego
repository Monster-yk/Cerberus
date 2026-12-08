# Block a PR that introduces a new high or critical code finding.
package cerberus.builtin.sast

import rego.v1

deny contains v if {
	input.pr.number > 0
	some f in input.findings
	f.scanner == "sast"
	f.is_new
	f.severity in {"critical", "high"}
	f.status == "open"
	v := {
		"policy": "no-new-high-sast",
		"message": sprintf("New %s finding %s in %s:%d", [f.severity, f.rule_id, f.file, f.line]),
		"severity": f.severity,
		"fingerprint": f.fingerprint,
	}
}
