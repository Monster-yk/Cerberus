package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/Monster-yk/cerberus/internal/retry"
)

// DefaultAPI is the public OSV API.
const DefaultAPI = "https://api.osv.dev"

// BatchSize is the most queries OSV accepts in one querybatch call.
const BatchSize = 1000

// Query asks about one package version.
type Query struct {
	Ecosystem string
	Name      string
	Version   string
}

// Client queries the OSV API with batching, retries and an in-memory cache
// of full advisories.
type Client struct {
	BaseURL string
	HTTP    *http.Client
	Retry   retry.Policy
	// Fetchers bounds parallel GET /v1/vulns calls.
	Fetchers int

	mu    sync.Mutex
	vulns map[string]Vuln
}

// NewClient returns a client for the public API.
func NewClient() *Client {
	return &Client{BaseURL: DefaultAPI, HTTP: &http.Client{Timeout: 60 * time.Second}, Retry: retry.Policy{Attempts: 4, Base: 500 * time.Millisecond}}
}

type batchReq struct {
	Queries []batchQuery `json:"queries"`
}

type batchQuery struct {
	Package   Package `json:"package"`
	Version   string  `json:"version"`
	PageToken string  `json:"page_token,omitempty"`
}

type batchResp struct {
	Results []struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

// apiVersion adapts versions to what OSV stores (Go versions have no "v").
func apiVersion(q Query) string {
	if q.Ecosystem == "Go" {
		return strings.TrimPrefix(q.Version, "v")
	}
	return q.Version
}

// QueryBatch returns, for each query, the IDs of advisories affecting it.
// Queries are sent BatchSize at a time; paged results are followed.
func (c *Client) QueryBatch(ctx context.Context, qs []Query) ([][]string, error) {
	out := make([][]string, len(qs))
	for start := 0; start < len(qs); start += BatchSize {
		end := min(start+BatchSize, len(qs))
		pending := make([]int, 0, end-start)
		tokens := map[int]string{}
		for i := start; i < end; i++ {
			pending = append(pending, i)
		}
		for len(pending) > 0 {
			req := batchReq{}
			for _, i := range pending {
				req.Queries = append(req.Queries, batchQuery{
					Package: Package{Ecosystem: qs[i].Ecosystem, Name: qs[i].Name}, Version: apiVersion(qs[i]), PageToken: tokens[i],
				})
			}
			var resp batchResp
			if err := c.post(ctx, "/v1/querybatch", req, &resp); err != nil {
				return nil, err
			}
			if len(resp.Results) != len(pending) {
				return nil, fmt.Errorf("osv: querybatch returned %d results for %d queries", len(resp.Results), len(pending))
			}
			var next []int
			for j, r := range resp.Results {
				i := pending[j]
				for _, v := range r.Vulns {
					out[i] = append(out[i], v.ID)
				}
				if r.NextPageToken != "" {
					tokens[i] = r.NextPageToken
					next = append(next, i)
				}
			}
			pending = next
		}
	}
	return out, nil
}

// Get returns a full advisory, cached after the first fetch.
func (c *Client) Get(ctx context.Context, id string) (Vuln, error) {
	c.mu.Lock()
	if v, ok := c.vulns[id]; ok {
		c.mu.Unlock()
		return v, nil
	}
	c.mu.Unlock()
	var v Vuln
	if err := c.get(ctx, "/v1/vulns/"+url.PathEscape(id), &v); err != nil {
		return Vuln{}, err
	}
	c.mu.Lock()
	if c.vulns == nil {
		c.vulns = map[string]Vuln{}
	}
	c.vulns[id] = v
	c.mu.Unlock()
	return v, nil
}

// Lookup implements Source: batch query, then fetch the advisories in parallel.
func (c *Client) Lookup(ctx context.Context, qs []Query) ([][]Vuln, error) {
	ids, err := c.QueryBatch(ctx, qs)
	if err != nil {
		return nil, err
	}
	unique := map[string]bool{}
	for _, l := range ids {
		for _, id := range l {
			unique[id] = true
		}
	}
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(max(c.Fetchers, 8))
	for id := range unique {
		g.Go(func() error {
			_, err := c.Get(gctx, id)
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	out := make([][]Vuln, len(qs))
	for i, l := range ids {
		for _, id := range l {
			v, _ := c.Get(ctx, id) // cached
			out[i] = append(out[i], v)
		}
	}
	return out, nil
}

func (c *Client) post(ctx context.Context, path string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, path, b, out)
}

func (c *Client) get(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodGet, path, nil, out)
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, out any) error {
	base := c.BaseURL
	if base == "" {
		base = DefaultAPI
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	return retry.Do(ctx, c.Retry, func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			return retry.Permanent(err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("User-Agent", "cerberus-sca")
		resp, err := hc.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
		if err != nil {
			return err
		}
		switch {
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			return fmt.Errorf("osv: %s %s: %d", method, path, resp.StatusCode)
		case resp.StatusCode != http.StatusOK:
			return retry.Permanent(fmt.Errorf("osv: %s %s: %d", method, path, resp.StatusCode))
		}
		if err := json.Unmarshal(data, out); err != nil {
			return retry.Permanent(fmt.Errorf("osv: decode %s: %w", path, err))
		}
		return nil
	})
}
