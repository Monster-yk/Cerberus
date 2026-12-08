package telemetry

import (
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// Registry holds Cerberus metrics (plus Go runtime and process metrics).
var Registry = prometheus.NewRegistry()

var (
	// HTTPDuration is API latency by route pattern (not raw path, to keep
	// cardinality bounded), method and status class.
	HTTPDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "cerberus_http_request_duration_seconds", Help: "API request latency.",
		Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10},
	}, []string{"route", "method", "code"})

	// ScanJobDuration is one scanner job's run time.
	ScanJobDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "cerberus_scan_job_duration_seconds", Help: "Scanner job duration.",
		Buckets: prometheus.ExponentialBuckets(0.25, 2, 12), // 0.25s .. ~8.5min
	}, []string{"scanner", "outcome"})

	// ScanJobs counts finished jobs by outcome (succeeded, failed, timeout).
	ScanJobs = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "cerberus_scan_jobs_total", Help: "Scanner jobs finished, by outcome.",
	}, []string{"scanner", "outcome"})

	// JobRetries counts redeliveries of queue messages.
	JobRetries = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "cerberus_queue_retries_total", Help: "Queue messages retried (nak with backoff).",
	}, []string{"subject"})

	// DeadLetters counts messages moved to the dead-letter subject.
	DeadLetters = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "cerberus_queue_dead_letters_total", Help: "Queue messages dead-lettered.",
	}, []string{"subject"})

	// QueuePending is the number of messages waiting per consumer.
	QueuePending = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "cerberus_queue_pending_messages", Help: "Messages waiting in a JetStream consumer.",
	}, []string{"consumer"})

	// Findings counts findings produced, by scanner and severity.
	Findings = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "cerberus_findings_total", Help: "Findings produced by scanners.",
	}, []string{"scanner", "severity"})

	// SandboxTimeouts counts scanner runs killed at their deadline.
	SandboxTimeouts = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "cerberus_sandbox_timeouts_total", Help: "Scanner runs killed by their timeout.",
	}, []string{"scanner"})

	// OutboxPublished counts outbox messages the relay published.
	OutboxPublished = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "cerberus_outbox_published_total", Help: "Outbox messages published.",
	})

	// WebhooksReceived counts GitHub deliveries by event and result.
	WebhooksReceived = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "cerberus_webhooks_total", Help: "GitHub webhook deliveries.",
	}, []string{"event", "result"})
)

func init() {
	Registry.MustRegister(
		collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		HTTPDuration, ScanJobDuration, ScanJobs, JobRetries, DeadLetters, QueuePending,
		Findings, SandboxTimeouts, OutboxPublished, WebhooksReceived,
	)
}

// Handler serves /metrics.
func Handler() http.Handler {
	return promhttp.HandlerFor(Registry, promhttp.HandlerOpts{Registry: Registry})
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(c int) {
	w.code = c
	w.ResponseWriter.WriteHeader(c)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// HTTPMetrics records request latency by chi route pattern. Mount it on a
// chi router so the pattern is known after routing.
func HTTPMetrics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
		next.ServeHTTP(sw, r)
		route := "unmatched"
		if rc := chi.RouteContext(r.Context()); rc != nil {
			if p := rc.RoutePattern(); p != "" {
				route = p
			}
		}
		HTTPDuration.WithLabelValues(route, r.Method, strconv.Itoa(sw.code/100)+"xx").Observe(time.Since(start).Seconds())
		// Name the otelhttp server span by route, now that routing is done.
		if span := trace.SpanFromContext(r.Context()); span.IsRecording() {
			span.SetName(r.Method + " " + route)
			span.SetAttributes(attribute.String("http.route", route))
		}
	})
}

// Serve runs a metrics-only HTTP server on addr (for workers, which have
// no API server). It returns when the server stops.
func Serve(addr string) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/metrics", Handler())
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.ListenAndServe() }()
	return srv
}
