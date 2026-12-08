# Block dependencies under a denied licence family.
package cerberus.builtin.licenses

import rego.v1

deny contains v if {
	some f in input.findings
	f.scanner == "deps"
	f.rule_id == "license-policy"
	f.is_new
	f.status == "open"
	v := {
		"policy": "denied-licenses",
		"message": f.title,
		"severity": f.severity,
		"fingerprint": f.fingerprint,
	}
}
