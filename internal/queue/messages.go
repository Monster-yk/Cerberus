// Package queue defines the pipeline's messages and a small JetStream wrapper
// with at-least-once delivery, bounded concurrency, retries and dead letters.
package queue

import (
	"time"

	"github.com/google/uuid"
)

// Stream and subjects. Every message lives in one stream; consumers filter by subject.
const (
	Stream = "SCANS"

	SubjectScanRequested = "scans.requested" // ingest -> scheduler
	SubjectJobsHigh      = "scans.jobs.high" // scheduler -> worker (default-branch scans)
	SubjectJobsLow       = "scans.jobs.low"  // scheduler -> worker (pull requests)
	SubjectScanStarted   = "scans.events.started"
	SubjectScanCompleted = "scans.events.completed" // worker -> notifier
	SubjectDead          = "scans.dead"             // poison messages, for humans
)

// Version is bumped when a message changes incompatibly. Consumers reject
// versions they don't understand instead of misreading them.
const Version = 1

// ScanRequested asks for a scan of one commit. Published by ingest.
type ScanRequested struct {
	Version        int       `json:"version"`
	RequestID      string    `json:"request_id"` // GitHub delivery ID: the idempotency key
	OrgID          uuid.UUID `json:"org_id"`
	RepositoryID   uuid.UUID `json:"repository_id"`
	InstallationID int64     `json:"installation_id"`
	Repo           string    `json:"repo"` // owner/name
	CommitSHA      string    `json:"commit_sha"`
	Trigger        string    `json:"trigger"` // pull_request, push, manual
	PRNumber       int       `json:"pr_number,omitempty"`
	HeadRef        string    `json:"head_ref,omitempty"`
	BaseRef        string    `json:"base_ref,omitempty"`
	BaseSHA        string    `json:"base_sha,omitempty"`
}

// ScanJob runs one scanner against one scan. Published by the scheduler.
type ScanJob struct {
	Version        int       `json:"version"`
	JobID          uuid.UUID `json:"job_id"`
	ScanID         uuid.UUID `json:"scan_id"`
	OrgID          uuid.UUID `json:"org_id"`
	RepositoryID   uuid.UUID `json:"repository_id"`
	InstallationID int64     `json:"installation_id"`
	Repo           string    `json:"repo"`
	CommitSHA      string    `json:"commit_sha"`
	Scanner        string    `json:"scanner"`
	Deadline       time.Time `json:"deadline"`
}

// ScanEvent reports a scan lifecycle change. Consumed by the notifier.
type ScanEvent struct {
	Version int       `json:"version"`
	ScanID  uuid.UUID `json:"scan_id"`
	OrgID   uuid.UUID `json:"org_id"`
	Status  string    `json:"status"`
}

// DeadLetter wraps a message that exhausted its retries.
type DeadLetter struct {
	Subject    string    `json:"subject"`
	Data       []byte    `json:"data"`
	Error      string    `json:"error"`
	Deliveries uint64    `json:"deliveries"`
	FailedAt   time.Time `json:"failed_at"`
}
