# Infrastructure as code

`cerberus scan iac [dir]` (and the `iac` scanner in the worker) checks
Terraform, Dockerfiles and Kubernetes manifests. Files are parsed as data;
nothing is planned, built or applied. Paths under `testdata/`,
`__fixtures__/`, `vendor/` and `node_modules/` are skipped.

| Kind | Detected by | Parser |
|---|---|---|
| Terraform | `*.tf` | `hashicorp/hcl/v2` native syntax; only literal values are judged |
| Dockerfile | `Dockerfile`, `Dockerfile.*`, `*.dockerfile`, `Containerfile` | line parser with `\` continuations |
| Kubernetes | `*.yaml`/`*.yml` containing `apiVersion:` and `kind:` | `yaml.v3` nodes (for line numbers), multi-document |

## Rules (37)

**Terraform (12):** `s3-public-acl`, `s3-public-access-block`, `sg-open-ssh`,
`sg-open-rdp`, `sg-open-all`, `ebs-unencrypted`, `rds-unencrypted`,
`rds-public`, `ec2-imdsv1`, `iam-wildcard`, `gcs-public`, `azure-storage-tls`.

**Dockerfile (8):** `root-user` (final stage), `latest-tag` (unpinned base;
build stages and `scratch` are exempt), `add-url`, `secret-in-env` (ENV/ARG
with a literal credential-looking value), `no-healthcheck`,
`curl-pipe-shell`, `sudo`, `expose-ssh`.

**Kubernetes in Go (10):** `privileged`, `host-network`, `host-pid-ipc`,
`run-as-root`, `privilege-escalation`, `no-resource-limits`, `latest-tag`,
`writable-root-fs`, `dangerous-capabilities`, `host-path`. Pod specs are found
in Pods, Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs and
CronJobs; pod-level `securityContext` is inherited by containers.

**Kubernetes in Rego (7):** `default-namespace`, `automount-sa-token`,
`no-probes`, `secret-env-literal`, `cluster-admin-binding`, `wildcard-rbac`,
`loadbalancer-open`. They live in
[`internal/scanner/iac/policies/k8s.rego`](../internal/scanner/iac/policies/k8s.rego):
each yields `{"id", "msg"}` for one manifest (`input` is the decoded
document). Adding a check is a Rego rule plus a catalogue entry in `rego.go`.

## Suppressing

Put `cerberus-ignore` (all rules) or `cerberus-ignore: <rule-id>` in a
comment on the line before the finding, with the reason:

```dockerfile
# cerberus-ignore: iac.docker.no-healthcheck -- distroless has no shell; Kubernetes probes /healthz
```

## Limits

- Terraform expressions that reference variables, locals or modules are not
  evaluated: `acl = var.acl` is not judged. Run the scanner on a
  `terraform show -json` plan for full coverage (not implemented yet).
- Helm templates are not rendered; scan `helm template` output.
