package grpcx

import (
	"context"
	"errors"
	"strconv"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/finding"
	findingsv1 "github.com/Monster-yk/cerberus/internal/gen/cerberus/findings/v1"
	"github.com/Monster-yk/cerberus/internal/notifier"
	"github.com/Monster-yk/cerberus/internal/queue"
)

const (
	defaultPageSize = 500
	maxPageSize     = 1000
	maxUpsert       = 10000
)

// Store is what the Findings service needs from persistence.
type Store interface {
	JobRef(ctx context.Context, jobID uuid.UUID) (queue.ScanJob, error)
	CompleteJob(ctx context.Context, job queue.ScanJob, fs []finding.Finding, jobErr error) (bool, error)
}

// Server implements findingsv1.FindingsServiceServer.
type Server struct {
	findingsv1.UnimplementedFindingsServiceServer
	Findings notifier.Findings // read side
	Store    Store             // write side
}

// ListFindings implements the RPC with offset page tokens.
func (s *Server) ListFindings(ctx context.Context, req *findingsv1.ListFindingsRequest) (*findingsv1.ListFindingsResponse, error) {
	scanID, err := uuid.Parse(req.GetScanId())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "scan_id must be a UUID")
	}
	size := int(req.GetPageSize())
	switch {
	case size <= 0:
		size = defaultPageSize
	case size > maxPageSize:
		size = maxPageSize
	}
	offset := 0
	if t := req.GetPageToken(); t != "" {
		if offset, err = strconv.Atoi(t); err != nil || offset < 0 {
			return nil, status.Error(codes.InvalidArgument, "invalid page_token")
		}
	}
	all, err := s.Findings.ListScanFindings(ctx, scanID)
	if err != nil {
		return nil, toStatus(err)
	}
	resp := &findingsv1.ListFindingsResponse{}
	if offset >= len(all) {
		return resp, nil
	}
	end := min(offset+size, len(all))
	for _, f := range all[offset:end] {
		resp.Findings = append(resp.Findings, toProto(f))
	}
	if end < len(all) {
		resp.NextPageToken = strconv.Itoa(end)
	}
	return resp, nil
}

// UpsertFindings stores one job's findings and completes the job.
func (s *Server) UpsertFindings(ctx context.Context, req *findingsv1.UpsertFindingsRequest) (*findingsv1.UpsertFindingsResponse, error) {
	jobID, err := uuid.Parse(req.GetJobId())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "job_id must be a UUID")
	}
	if len(req.GetFindings()) > maxUpsert {
		return nil, status.Errorf(codes.InvalidArgument, "at most %d findings per call", maxUpsert)
	}
	job, err := s.Store.JobRef(ctx, jobID)
	if err != nil {
		return nil, toStatus(err)
	}
	fs := make([]finding.Finding, 0, len(req.GetFindings()))
	for i, p := range req.GetFindings() {
		f := fromProto(p)
		f.Scanner = job.Scanner // a job may only report for its own scanner
		if f.RuleID == "" || f.File == "" || !finding.ValidSeverity(f.Severity) {
			return nil, status.Errorf(codes.InvalidArgument, "finding %d: rule_id, file and severity are required", i)
		}
		fs = append(fs, f)
	}
	finding.AssignFingerprints(fs)
	var jobErr error
	if req.GetError() != "" {
		jobErr = errors.New(req.GetError())
		fs = nil
	}
	done, err := s.Store.CompleteJob(ctx, job, fs, jobErr)
	if err != nil {
		return nil, toStatus(err)
	}
	return &findingsv1.UpsertFindingsResponse{Stored: int32(len(fs)), ScanCompleted: done}, nil //nolint:gosec // bounded by maxUpsert
}

func toStatus(err error) error {
	switch {
	case errors.Is(err, apperr.ErrNotFound):
		return status.Error(codes.NotFound, "not found")
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, "canceled")
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, "deadline exceeded")
	default:
		return status.Error(codes.Internal, "internal error")
	}
}
