# Kubernetes

## Plain manifests (kind / k3d)

```sh
kind create cluster --name cerberus
kubectl apply -k deploy/k8s
kubectl -n cerberus create secret generic cerberus-github-app --from-file=github-app.pem
kubectl -n cerberus get pods
```

`deploy/k8s` includes Postgres and NATS StatefulSets for local clusters.
Each component is a Deployment with:

- restricted Pod Security (namespace label), `runAsNonRoot`, a seccomp
  RuntimeDefault profile, no service account token;
- read-only root filesystem, all capabilities dropped, no privilege
  escalation, a sized `emptyDir` for `/tmp` (4 GiB for workers, which unpack
  repositories);
- requests and limits, plus readiness (`/readyz` for HTTP services) and
  liveness probes;
- a `metrics` port (9464) annotated for Prometheus.

NetworkPolicies deny ingress by default, allow traffic inside the
namespace, and allow the ingress controller to reach api and ingest only.
Migrations run as a Job.

The manifests pass Cerberus's own IaC scanner (`cerberus scan iac
deploy/k8s`), which CI enforces.

## Helm

```sh
kubectl create secret generic cerberus-secrets --from-env-file=prod.env
helm install cerberus deploy/helm/cerberus \
  --set existingSecret=cerberus-secrets \
  --set ingress.host=cerberus.example.com
```

- Migrations run as a `pre-install,pre-upgrade` hook, so an upgrade with a
  failing migration stops before new pods roll out.
- Workers get a HorizontalPodAutoscaler (2-10 replicas) on CPU. With
  prometheus-adapter exposing `cerberus_queue_pending_messages`, enable
  `autoscaling.worker.queueDepth` to scale on backlog per pod. Scale-down
  is slow (5 min window, one pod per minute) because scan traffic is bursty
  and a worker drains its jobs for up to 120 s on shutdown.
- `postgres.enabled` / `nats.enabled` add in-cluster dependencies for
  trying it out. Use a managed Postgres (or CloudNativePG) in production.

CI lints the chart, renders it with every option, validates the output
with kubeconform, and scans it with `cerberus scan iac`.

## Backups

`scripts/backup.sh` writes a custom-format `pg_dump` with a checksum and
keeps the newest 14. `scripts/restore.sh` refuses any database that is not
empty, restores, then prints the migration version and row counts. Practise
both, and the migration rollback drill
(`scripts/migration-rollback-drill.sh`), on a scratch database.
