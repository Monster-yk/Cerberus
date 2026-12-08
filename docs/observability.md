# Observability

## Traces

Every service calls `telemetry.Setup`. Spans are exported over OTLP/HTTP when
`OTEL_EXPORTER_OTLP_ENDPOINT` is set (standard OTel variables apply;
`OTEL_TRACES_SAMPLER_ARG` is the parent-based sampling ratio). W3C trace
context is propagated even when export is off.

One scan is one trace:

```
POST /webhooks/github        (ingest, otelhttp)
 └ INSERT outbox             (otelpgx; traceparent stored in outbox.trace_parent)
   └ publish scans.requested (relay restores the stored context, injects NATS headers)
     └ process scans.requested   (scheduler)
       └ publish scans.jobs.high
         └ process scans.jobs.high   (worker)
           └ scan sast               (cerberus.scanner, cerberus.findings)
             └ publish scans.events.completed
               └ process ...         (notifier → GitHub check run)
```

The outbox is why `trace_parent` exists. The relay publishes from a
background loop, long after the request context is gone, so the trace
context is stored with the row (migration 00008) and restored for the
publish. Query spans record statement text only, never arguments.

## Metrics

Each service serves `/metrics` on `METRICS_ADDR` (default `:9464`), a
separate listener that is never routed publicly.

| Metric | Labels |
|---|---|
| `cerberus_http_request_duration_seconds` | route (chi pattern), method, code class |
| `cerberus_scan_job_duration_seconds`, `cerberus_scan_jobs_total` | scanner, outcome (succeeded/failed/timeout/cancelled) |
| `cerberus_queue_pending_messages` | consumer |
| `cerberus_queue_retries_total`, `cerberus_queue_dead_letters_total` | subject |
| `cerberus_findings_total` | scanner, severity |
| `cerberus_sandbox_timeouts_total` | scanner |
| `cerberus_webhooks_total` | event (known types only), result |
| `cerberus_outbox_published_total` | |

Labels are bounded on purpose: routes are patterns (`/v1/findings/{id}`),
not paths. The webhook event comes from an unsigned header, so only event
types we parse become label values.

## Stack

`deploy/observability/compose.yaml` overlays the compose stack with the
OTel collector, Tempo, Prometheus, Loki (fed by Alloy from container logs)
and Grafana. Grafana comes with Prometheus, Tempo and Loki provisioned and
linked: exemplars and log `trace_id` jump to the trace, and traces jump to
logs. It also has the **Cerberus overview** dashboard: throughput, failure
rate, backlog, p50/p95 per scanner, retries and dead letters, findings by
severity, API latency by route, webhooks, heap, and error logs.

## Alerts

`deploy/observability/prometheus/alerts.yml`: `ScanFailureRateHigh` (>5%
for 10m), `QueueBacklogGrowing`, `DeadLetters`, `APIHighLatency` (p95 > 1s),
`APIErrorRate` (>2% 5xx), `ServiceDown`. `alerts_test.yml` holds promtool
unit tests that make each alert fire, or stay quiet, on synthetic series.
CI runs them.
