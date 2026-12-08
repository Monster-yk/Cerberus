# Load tests (k6)

Run against the compose stack with the observability overlay so Grafana shows
what happens while k6 drives traffic.

```sh
k6 run -e BASE=http://localhost:8081 -e SECRET=$GITHUB_WEBHOOK_SECRET loadtest/webhooks.js
k6 run -e BASE=http://localhost:8080 -e KEY=$CERBERUS_API_KEY loadtest/dashboard.js
```

Record p95 latency, scans per minute (`cerberus_scan_jobs_total`), and
memory per service (`go_memstats_heap_inuse_bytes`) in
[docs/benchmarks.md](../docs/benchmarks.md). The thresholds in each script
fail the run if p95 or the error rate regress.

Disable the API rate limiter for the dashboard test (`RATE_LIMIT_RPS=0`),
or you will measure the limiter.
