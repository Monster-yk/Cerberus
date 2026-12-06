package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Monster-yk/cerberus/internal/retry"
)

// fakeOSV answers querybatch for 500+ packages and pages one result.
func fakeOSV(t *testing.T, fails int32) (*httptest.Server, *atomic.Int32) {
	var calls atomic.Int32
	var failed atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if failed.Load() < fails {
			failed.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		switch {
		case r.URL.Path == "/v1/querybatch":
			var req batchReq
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
			}
			if len(req.Queries) > BatchSize {
				t.Errorf("batch of %d", len(req.Queries))
			}
			type res struct {
				Vulns []map[string]string `json:"vulns"`
				Next  string              `json:"next_page_token,omitempty"`
			}
			out := struct {
				Results []res `json:"results"`
			}{}
			for _, q := range req.Queries {
				switch {
				case q.Package.Name == "lodash" && q.PageToken == "":
					out.Results = append(out.Results, res{Vulns: []map[string]string{{"id": "GHSA-1"}}, Next: "p2"})
				case q.Package.Name == "lodash":
					out.Results = append(out.Results, res{Vulns: []map[string]string{{"id": "GHSA-2"}}})
				case q.Package.Name == "gin" && q.Version != "1.9.0":
					t.Errorf("Go version should be sent without v: %s", q.Version)
					out.Results = append(out.Results, res{})
				default:
					out.Results = append(out.Results, res{})
				}
			}
			_ = json.NewEncoder(w).Encode(out)
		case strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			_, _ = fmt.Fprintf(w, `{"id":%q,"modified":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`, id)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestLookup500Packages(t *testing.T) {
	srv, calls := fakeOSV(t, 0)
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client(), Retry: retry.Policy{Attempts: 3, Base: time.Millisecond}}
	qs := []Query{{"npm", "lodash", "4.17.20"}, {"Go", "gin", "v1.9.0"}}
	for i := range 1200 {
		qs = append(qs, Query{"npm", fmt.Sprintf("pkg-%d", i), "1.0.0"})
	}
	res, err := c.Lookup(context.Background(), qs)
	if err != nil {
		t.Fatal(err)
	}
	if len(res[0]) != 2 || res[0][0].ID != "GHSA-1" || res[0][1].ID != "GHSA-2" || len(res[1]) != 0 {
		t.Fatalf("res[0]=%v", res[0])
	}
	// 2 batches (1000 + 202), 1 page follow-up, 2 advisory fetches.
	if n := calls.Load(); n != 5 {
		t.Fatalf("calls = %d", n)
	}
	// A second lookup reuses the advisory cache.
	if _, err := c.Lookup(context.Background(), qs[:1]); err != nil || calls.Load() != 7 {
		t.Fatalf("calls after cached lookup = %d", calls.Load())
	}
}

func TestRetriesOn503(t *testing.T) {
	srv, _ := fakeOSV(t, 2)
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client(), Retry: retry.Policy{Attempts: 4, Base: time.Millisecond}}
	if _, err := c.QueryBatch(context.Background(), []Query{{"npm", "x", "1"}}); err != nil {
		t.Fatal(err)
	}
}
