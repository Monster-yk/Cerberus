# AI explanations and autofix

Both are off by default.

| Variable | Default | |
|---|---|---|
| `LLM_PROVIDER` | (off) | `ollama` enables explanations |
| `LLM_URL` | `http://127.0.0.1:11434` | Ollama server |
| `LLM_MODEL` | `qwen2.5-coder:7b` | any model that follows JSON schemas |
| `AUTOFIX` | `false` | `true` lets members open fix PRs (needs the GitHub App) |

## Explanations

`POST /v1/findings/{id}/explain` (member) returns a summary, impact,
exploitability, fix steps and a false-positive hint. The model is treated
as untrusted on both sides:

- **What leaves**: a prompt built from the finding, passed through
  `llm.Redact`: lines the secret rules match are replaced entirely, and
  credential assignments, high-entropy tokens, credentials in URLs, e-mail
  addresses, private IPs and home-directory user names are masked. Secret
  findings are never sent at all (422). Ollama is the only provider, so by
  default nothing leaves the machine.
- **What comes back**: Ollama's structured output is constrained by a JSON
  Schema, and the reply is parsed again strictly: unknown fields, a missing
  summary, an out-of-range enum or too many steps are rejected, lengths are
  capped, and the reserved `model`/`cached` fields cannot be set by the
  model. The dashboard renders it as text, never HTML. The prompt tells the
  model that finding content is untrusted, but nothing depends on that.
- **Cache**: keyed by org, fingerprint, model and prompt version
  (`llm_explanations`, row-level security). The same issue in the next scan
  costs nothing; a prompt change (`PromptVersion`) invalidates everything.
- **Audit**: each fresh explanation writes `finding.explain`.

## Autofix

`GET /v1/findings/{id}/fix` previews; `POST` opens a pull request (member,
`fixes:create`).

- **Dependency bumps**: from the SCA remediation ("Upgrade X to Y or
  later."), edit the manifest next to the lockfile: `go.mod` require lines,
  `package.json` ranges (keeping `^`/`~`), `requirements*.txt` pins (PEP
  503 name matching). Formatting is preserved by editing text, and the
  result is re-validated. The PR says which command refreshes the lockfile.
- **Templates**: one-line fixes for rules whose remedy is mechanical
  (`InsecureSkipVerify: true`, MD5/SHA-1, TLS 1.0/1.1, insecure cookies,
  `rejectUnauthorized: false`, Terraform public ACL/RDS/IMDSv1,
  privileged pods...). The rewrite applies only if the finding's line still
  matches.
- **The PR**: a deterministic `cerberus/fix-<hash>` branch from the default
  branch (a retry cannot open duplicates), each file re-read and compared
  with what the fix was computed from (stale → refused), paths validated
  (no `..`, no absolute paths, nothing under `.github/`), and a body with
  the diff. Nothing is ever merged or pushed to the default branch.
