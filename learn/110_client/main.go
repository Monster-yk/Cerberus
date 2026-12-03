// Package main demonstrates that httpx.Get times out against a slow server.
package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/Monster-yk/cerberus/internal/httpx"
)

func main() {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(10 * time.Second)
		_, _ = fmt.Fprintln(w, "too late")
	}))
	defer srv.Close()

	client := httpx.NewClient(3 * time.Second)

	// 1) Client timeout (3s).
	start := time.Now()
	_, err := httpx.Get(context.Background(), client, srv.URL)
	fmt.Printf("client timeout: err=%v after=%s\n", err, time.Since(start).Round(time.Millisecond))

	// 2) Context timeout (1s): the shorter deadline wins.
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	start = time.Now()
	_, err = httpx.Get(ctx, client, srv.URL)
	fmt.Printf("ctx timeout:    err=%v after=%s\n", err, time.Since(start).Round(time.Millisecond))
}
