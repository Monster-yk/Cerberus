-- +goose Up
-- Phase 7: SAST findings carry a source-to-sink trace.
ALTER TABLE findings ADD COLUMN trace jsonb;
ALTER TABLE findings ADD CONSTRAINT findings_trace_check
    CHECK (trace IS NULL OR (jsonb_typeof(trace) = 'array' AND jsonb_array_length(trace) <= 32));

-- +goose Down
ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_trace_check;
ALTER TABLE findings DROP COLUMN IF EXISTS trace;
