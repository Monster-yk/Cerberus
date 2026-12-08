-- Phase 10: carry the W3C trace context of the request that wrote an
-- outbox row, so the relay's publish continues the same trace.

-- +goose Up
ALTER TABLE outbox ADD COLUMN trace_parent text NOT NULL DEFAULT '' CHECK (length(trace_parent) <= 128);

-- +goose Down
ALTER TABLE outbox DROP COLUMN trace_parent;
