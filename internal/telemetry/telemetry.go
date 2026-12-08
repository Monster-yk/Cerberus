// Package telemetry wires OpenTelemetry tracing (OTLP export, W3C trace
// context propagation over HTTP and NATS) and Prometheus metrics.
//
// Tracing is opt-in: set OTEL_EXPORTER_OTLP_ENDPOINT (standard OTel env
// vars apply). Without it, spans are not recorded but trace context is
// still propagated, so a downstream service with tracing on keeps the
// trace intact.
package telemetry

import (
	"context"
	"errors"
	"os"
	"strconv"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.40.0"
	"go.opentelemetry.io/otel/trace"
)

// Setup installs the global tracer provider and propagator for service.
// The returned function flushes and stops the exporter.
func Setup(ctx context.Context, service, version string) (func(context.Context) error, error) {
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	if os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") == "" && os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") == "" {
		return func(context.Context) error { return nil }, nil
	}
	exp, err := otlptracehttp.New(ctx)
	if err != nil {
		return nil, err
	}
	res, err := resource.Merge(resource.Default(), resource.NewWithAttributes(semconv.SchemaURL,
		semconv.ServiceName(service), semconv.ServiceVersion(version)))
	if err != nil && !errors.Is(err, resource.ErrSchemaURLConflict) {
		return nil, err
	}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp, sdktrace.WithBatchTimeout(2*time.Second)),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(sampleRatio()))),
	)
	otel.SetTracerProvider(tp)
	return tp.Shutdown, nil
}

func sampleRatio() float64 {
	f, err := strconv.ParseFloat(os.Getenv("OTEL_TRACES_SAMPLER_ARG"), 64)
	if err != nil || f < 0 || f > 1 {
		return 1
	}
	return f
}

// Tracer returns the project tracer.
func Tracer() trace.Tracer { return otel.Tracer("github.com/Monster-yk/cerberus") }

// Inject writes the trace context of ctx into a header map.
func Inject(ctx context.Context, h map[string][]string) {
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(h))
}

// Extract returns ctx carrying the remote trace context found in h.
func Extract(ctx context.Context, h map[string][]string) context.Context {
	return otel.GetTextMapPropagator().Extract(ctx, propagation.HeaderCarrier(h))
}

// TraceParent returns the W3C traceparent of ctx ("" if none), for
// storing next to an outbox row.
func TraceParent(ctx context.Context) string {
	h := map[string][]string{}
	Inject(ctx, h)
	if v := h["Traceparent"]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// WithTraceParent restores a stored traceparent into ctx.
func WithTraceParent(ctx context.Context, tp string) context.Context {
	if tp == "" {
		return ctx
	}
	return Extract(ctx, map[string][]string{"Traceparent": {tp}})
}
