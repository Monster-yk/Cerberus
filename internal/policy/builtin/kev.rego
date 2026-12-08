# Block any dependency with a vulnerability that is exploited in the wild.
package cerberus.builtin.kev

import rego.v1

deny contains v if {
	some f in input.findings
	f.scanner == "deps"
	f.kev
	f.status == "open"
	v := {
		"policy": "no-kev-vulnerabilities",
		"message": sprintf("%s is in CISA's Known Exploited Vulnerabilities catalogue (%s)", [f.title, f.rule_id]),
		"severity": "critical",
		"fingerprint": f.fingerprint,
	}
}
