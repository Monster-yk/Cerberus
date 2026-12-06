package grpcx

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	findingsv1 "github.com/Monster-yk/cerberus/internal/gen/cerberus/findings/v1"
	"github.com/Monster-yk/cerberus/internal/notifier"
)

// Client reads findings over gRPC; it satisfies notifier.Findings.
type Client struct {
	rpc findingsv1.FindingsServiceClient
}

// NewClient wraps an existing connection.
func NewClient(cc grpc.ClientConnInterface) *Client {
	return &Client{rpc: findingsv1.NewFindingsServiceClient(cc)}
}

// Dial connects to addr. Internal traffic is plaintext inside the cluster
// network; the bearer token still authenticates callers.
func Dial(addr, token string, extra ...grpc.DialOption) (*grpc.ClientConn, error) {
	opts := append([]grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		ClientInterceptor(token),
	}, extra...)
	return grpc.NewClient(addr, opts...)
}

// ListScanFindings fetches every page.
func (c *Client) ListScanFindings(ctx context.Context, scanID uuid.UUID) ([]notifier.Stored, error) {
	var out []notifier.Stored
	token := ""
	for {
		resp, err := c.rpc.ListFindings(ctx, &findingsv1.ListFindingsRequest{
			ScanId: scanID.String(), PageSize: maxPageSize, PageToken: token,
		})
		if err != nil {
			return nil, fmt.Errorf("list findings: %w", err)
		}
		for _, p := range resp.GetFindings() {
			s, err := storedFromProto(p)
			if err != nil {
				return nil, fmt.Errorf("finding id: %w", err)
			}
			out = append(out, s)
		}
		if token = resp.GetNextPageToken(); token == "" {
			return out, nil
		}
	}
}

// UpsertFindings submits a job's results.
func (c *Client) UpsertFindings(ctx context.Context, req *findingsv1.UpsertFindingsRequest) (*findingsv1.UpsertFindingsResponse, error) {
	return c.rpc.UpsertFindings(ctx, req)
}
