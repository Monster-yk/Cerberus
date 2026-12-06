// Package artifacts stores scan artifacts (SBOMs, SARIF, reports) in object
// storage: MinIO/S3 in deployments, a directory in tests and the CLI.
package artifacts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// Store saves and links artifacts.
type Store interface {
	Put(ctx context.Context, key string, data []byte, contentType string) error
	// URL returns a link to download key, valid for ttl where supported.
	URL(ctx context.Context, key string, ttl time.Duration) (string, error)
}

// ValidKey rejects keys that could escape a prefix.
func ValidKey(key string) error {
	if key == "" || strings.HasPrefix(key, "/") || strings.Contains(key, "..") || strings.Contains(key, "\\") {
		return fmt.Errorf("artifacts: invalid key %q", key)
	}
	return nil
}

// MinIO is an S3-compatible bucket.
type MinIO struct {
	client *minio.Client
	bucket string
}

// MinIOConfig configures the client.
type MinIOConfig struct {
	Endpoint  string // host:port
	AccessKey string
	SecretKey string
	Bucket    string
	Secure    bool
}

// NewMinIO connects and creates the bucket if needed.
func NewMinIO(ctx context.Context, c MinIOConfig) (*MinIO, error) {
	cl, err := minio.New(c.Endpoint, &minio.Options{Creds: credentials.NewStaticV4(c.AccessKey, c.SecretKey, ""), Secure: c.Secure})
	if err != nil {
		return nil, err
	}
	ok, err := cl.BucketExists(ctx, c.Bucket)
	if err != nil {
		return nil, fmt.Errorf("artifacts: bucket check: %w", err)
	}
	if !ok {
		if err := cl.MakeBucket(ctx, c.Bucket, minio.MakeBucketOptions{}); err != nil {
			return nil, fmt.Errorf("artifacts: create bucket: %w", err)
		}
	}
	return &MinIO{client: cl, bucket: c.Bucket}, nil
}

// Put uploads data.
func (m *MinIO) Put(ctx context.Context, key string, data []byte, contentType string) error {
	if err := ValidKey(key); err != nil {
		return err
	}
	_, err := m.client.PutObject(ctx, m.bucket, key, bytes.NewReader(data), int64(len(data)), minio.PutObjectOptions{ContentType: contentType})
	return err
}

// URL returns a presigned GET link.
func (m *MinIO) URL(ctx context.Context, key string, ttl time.Duration) (string, error) {
	u, err := m.client.PresignedGetObject(ctx, m.bucket, key, ttl, url.Values{})
	if err != nil {
		return "", err
	}
	return u.String(), nil
}

// Ping checks the bucket is reachable (for readiness probes).
func (m *MinIO) Ping(ctx context.Context) error {
	_, err := m.client.BucketExists(ctx, m.bucket)
	return err
}

// Dir stores artifacts as files under Root.
type Dir struct{ Root string }

// Put writes the file.
func (d Dir) Put(_ context.Context, key string, data []byte, _ string) error {
	if err := ValidKey(key); err != nil {
		return err
	}
	p := filepath.Join(d.Root, filepath.FromSlash(key))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	return os.WriteFile(p, data, 0o600)
}

// URL returns a file:// URL.
func (d Dir) URL(_ context.Context, key string, _ time.Duration) (string, error) {
	if err := ValidKey(key); err != nil {
		return "", err
	}
	p, err := filepath.Abs(filepath.Join(d.Root, filepath.FromSlash(key)))
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return "file://" + filepath.ToSlash(p), nil
}
