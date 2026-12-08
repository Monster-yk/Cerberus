# ADR 0006: the language model is untrusted, in both directions

- Status: accepted
- Date: 2026-12-08

## Context

Step 466 adds AI explanations of findings. A finding contains code from the
scanned repository, which may include credentials, personal data and text
written by an attacker (a PR author controls comments and strings). The
model's output is shown to developers and could be used to drive changes.

## Decision

1. **Local by default.** The only provider is Ollama. Adding a hosted
   provider is a separate decision with its own data-processing review.
2. **Redact before sending; never send secrets.** Secret-scanner findings
   are refused outright. Everything else goes through `llm.Redact`, which
   reuses the secret rules plus heuristics. Redaction is tested with real
   key shapes.
3. **Schema in, schema out.** The request carries a JSON Schema, and the
   reply is re-validated strictly in Go. Free text is never interpreted.
4. **Advice only.** An explanation cannot change a finding's status,
   severity or policy outcome. Autofix does not use the model at all:
   dependency bumps and templates are deterministic, reviewable, and go
   through a pull request.
5. **Render as text.** The UI never uses `dangerouslySetInnerHTML` for
   model output.

## Consequences

- Prompt injection in scanned code can at worst produce a misleading
  explanation, labelled as AI output, for one finding.
- Explanations are less rich than with a frontier model and full context.
  That is acceptable for an optional feature; the deterministic scanners
  remain the source of truth.
- Caching by fingerprint makes repeated explanations free and stable.
