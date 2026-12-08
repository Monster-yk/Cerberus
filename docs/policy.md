# Policy as code

Cerberus evaluates [Rego](https://www.openpolicyagent.org/docs/latest/policy-language/)
policies (Open Policy Agent, embedded) after every scan. Any denial fails the
GitHub check, alongside the repository's `fail_on` threshold.

## Writing a policy

```rego
package cerberus.team          # must be under cerberus.

import rego.v1

deny contains msg if {
	input.branch == "main"
	some f in input.findings
	f.severity == "critical"
	f.status == "open"
	msg := sprintf("critical %s in %s", [f.rule_id, f.file])
}
```

A denial is a string or an object `{"policy", "message", "severity", "fingerprint"}`.

## Input

```json
{
  "scan":   {"id": "uuid", "trigger": "pull_request|push|manual|schedule", "commit": "sha"},
  "repo":   {"full_name": "acme/api", "default_branch": "main", "tags": ["internet-facing"]},
  "branch": "feature/x",
  "pr":     {"number": 12, "base": "main"},
  "findings": [{
    "scanner": "secrets|deps|sast", "rule_id": "...", "severity": "critical|high|medium|low|info",
    "title": "...", "file": "...", "line": 1, "cwe": "CWE-89", "fingerprint": "...",
    "is_new": true, "status": "open", "kev": false, "epss": 0.12, "risk_score": 73
  }]
}
```

`is_new` means introduced by this pull request (always true for pushes).

## Built-in policies

| File | Denies |
|---|---|
| secrets.rego | new high/critical secrets |
| kev.rego | dependencies with a CISA KEV vulnerability |
| licenses.rego | newly added dependencies with a denied licence |
| sast.rego | new high/critical SAST findings on a pull request |

Turn them off per org on the Policies page (`PUT /v1/policy-settings`).

## Where policies come from

1. Built-ins (if enabled) and the org's policies (Policies page / `PUT /v1/policies/{name}`).
2. The repository's own `.cerberus/policy.rego`, read by the worker.

The two sets are compiled and evaluated separately. A pull request that edits
`.cerberus/policy.rego` can add denials but never remove the org's, and a
policy that fails to compile or evaluate **fails closed** with a violation.

## Safety

Policies are code. They run with:

- no network, host or non-deterministic built-ins (`http.send`,
  `net.lookup_ip_addr`, `opa.runtime`, `rand.intn`, `time.now_ns`, `uuid.rfc4122`, `trace`)
  removed from the compiler's capabilities, so using them is a compile error;
- a 64 KiB size limit per file;
- a 2-second evaluation deadline;
- strict built-in errors.

OPA has no memory limit; the deadline and the size cap bound practical use,
and the notifier runs as a separate process.

## Editor

The Policies page compiles and evaluates a policy against sample input via
`POST /v1/policies/evaluate`, showing compile errors with line and column.
