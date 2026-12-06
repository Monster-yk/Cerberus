// Package grpcx holds the internal gRPC Findings service, its client and the
// interceptors shared by both sides.
package grpcx

import (
	"context"
	"crypto/subtle"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/Monster-yk/cerberus/internal/httpx"
)

const (
	requestIDHeader = "x-request-id"
	authHeader      = "authorization"
)

// ServerInterceptors returns, in order: panic recovery, request ID, auth
// (skipped when token is empty) and access logging.
func ServerInterceptors(log *slog.Logger, token string) grpc.ServerOption {
	return grpc.ChainUnaryInterceptor(recoverer(log), requestID, auth(token), logger(log))
}

func recoverer(log *slog.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (resp any, err error) {
		defer func() {
			if r := recover(); r != nil {
				log.ErrorContext(ctx, "grpc panic", "method", info.FullMethod, "panic", r)
				err = status.Error(codes.Internal, "internal error")
			}
		}()
		return h(ctx, req)
	}
}

func requestID(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
	id := first(ctx, requestIDHeader)
	if id == "" {
		id = uuid.NewString()
	}
	_ = grpc.SetHeader(ctx, metadata.Pairs(requestIDHeader, id))
	return h(httpx.WithRequestID(ctx, id), req)
}

func auth(token string) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
		if token == "" {
			return h(ctx, req)
		}
		got, ok := strings.CutPrefix(first(ctx, authHeader), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			return nil, status.Error(codes.Unauthenticated, "missing or invalid token")
		}
		return h(ctx, req)
	}
}

func logger(log *slog.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
		start := time.Now()
		resp, err := h(ctx, req)
		log.InfoContext(ctx, "grpc request", "method", info.FullMethod, "code", status.Code(err).String(),
			"duration_ms", time.Since(start).Milliseconds(), "request_id", httpx.RequestIDFrom(ctx))
		return resp, err
	}
}

// ClientInterceptor forwards the caller's request ID and the bearer token.
func ClientInterceptor(token string) grpc.DialOption {
	return grpc.WithChainUnaryInterceptor(func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, inv grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		if id := httpx.RequestIDFrom(ctx); id != "" {
			ctx = metadata.AppendToOutgoingContext(ctx, requestIDHeader, id)
		}
		if token != "" {
			ctx = metadata.AppendToOutgoingContext(ctx, authHeader, "Bearer "+token)
		}
		return inv(ctx, method, req, reply, cc, opts...)
	})
}

func first(ctx context.Context, key string) string {
	md, _ := metadata.FromIncomingContext(ctx)
	if v := md.Get(key); len(v) > 0 {
		return v[0]
	}
	return ""
}
