# Security policy

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability
reporting ("Report a vulnerability" on the Security tab of this repository).
Include the version or commit, a description, and steps to reproduce.

You can expect an acknowledgement within 3 working days and a fix or a
plan within 30 days for high and critical issues. Reporters are credited in
the release notes unless they ask not to be.

## Supported versions

| Version | Supported |
|---|---|
| 1.x (latest minor) | yes |
| < 1.0 | no |

## Scope

In scope: the Cerberus services, CLI, Helm chart, container images and
the scanning sandbox. Especially interesting:

- escaping the scan sandbox or the workspace from a malicious repository;
- reading or changing another organisation's data (row-level security bypass);
- authentication or authorisation bypass, CSRF, session fixation;
- leaking discovered secrets (unmasked snippets, logs, LLM prompts);
- DAST scanning a host without verified ownership.

Out of scope: findings in `testdata/` fixtures (deliberately vulnerable),
the `deploy/dast-lab` applications, and denial of service needing more
traffic than the documented rate limits allow.

## How releases are protected

- Releases are built by GitHub Actions from a tag. Binaries, checksums and
  container images are signed with keyless **cosign** (Sigstore). They
  carry **SLSA build provenance** attestations and **SBOMs** (SPDX for
  archives, BuildKit SBOM attestations for images).
- Verify a binary:
  ```sh
  cosign verify-blob --certificate checksums.txt.pem --signature checksums.txt.sig \
    --certificate-identity-regexp 'https://github.com/Monster-yk/cerberus/.github/workflows/release.yml@refs/tags/v.*' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
  sha256sum --check --ignore-missing checksums.txt
  gh attestation verify cerberus_*_linux_amd64.tar.gz --repo Monster-yk/cerberus
  ```
- Verify an image:
  ```sh
  cosign verify ghcr.io/monster-yk/cerberus-api:1.0.0 \
    --certificate-identity-regexp 'https://github.com/Monster-yk/cerberus/.*' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```
- Every CI run executes `govulncheck`, Cerberus's own secrets, SAST and IaC
  scanners on this repository, and fuzz tests on the parsers.

The design-level review is in [docs/security-review.md](docs/security-review.md).
