package telemetry

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestTraceParentRoundTrip(t *testing.T) {
	otel.SetTextMapPropagator(propagation.TraceContext{})
	rec := tracetest.NewSpanRecorder()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec)))

	ctx, parent := Tracer().Start(context.Background(), "webhook")
	tp := TraceParent(ctx)
	parent.End()
	if !strings.HasPrefix(tp, "00-"+parent.SpanContext().TraceID().String()) {
		t.Fatalf("traceparent %q", tp)
	}
	// Stored in the outbox, restored by the relay, injected into NATS headers,
	// extracted by the consumer: the child joins the same trace.
	h := map[string][]string{}
	Inject(WithTraceParent(context.Background(), tp), h)
	_, child := Tracer().Start(Extract(context.Background(), h), "worker")
	child.End()
	if child.SpanContext().TraceID() != parent.SpanContext().TraceID() {
		t.Error("trace not continued")
	}
	if WithTraceParent(context.Background(), "") == nil || TraceParent(context.Background()) != "" {
		t.Error("empty cases")
	}
}

func TestMetricsEndpoint(t *testing.T) {
	r := chi.NewRouter()
	r.Use(HTTPMetrics)
	r.Get("/v1/findings/{id}", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	for _, id := range []string{"a", "b", "c"} {
		r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/v1/findings/"+id, nil))
	}
	ScanJobs.WithLabelValues("sast", "succeeded").Inc()

	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	b, _ := io.ReadAll(rec.Body)
	body := string(b)
	for _, want := range []string{
		`cerberus_http_request_duration_seconds_count{code="2xx",method="GET",route="/v1/findings/{id}"} 3`,
		`cerberus_scan_jobs_total{outcome="succeeded",scanner="sast"} 1`,
		"go_goroutines",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(body, `route="/v1/findings/a"`) {
		t.Error("raw path used as a label")
	}
}

func TestSetupWithoutEndpointIsNoop(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	stop, err := Setup(context.Background(), "test", "dev")
	if err != nil || stop(context.Background()) != nil {
		t.Fatal(err)
	}
}
