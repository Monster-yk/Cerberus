package dast

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

// UserAgent identifies the scanner in target logs.
const UserAgent = "Cerberus-DAST/1.0 (+https://github.com/Monster-yk/cerberus/blob/master/docs/dast-ethics.md)"

// ErrKilled means the kill switch tripped.
var ErrKilled = errors.New("dast: kill switch")

// ErrBudget means the request budget ran out.
var ErrBudget = errors.New("dast: request budget exhausted")

// Client sends every request the scanner makes: it enforces scope, the
// rate limit, the request budget and the kill switch.
type Client struct {
	HTTP        *http.Client
	Scope       Scope
	Limiter     *rate.Limiter
	MaxRequests int64
	KillFile    string // if this file exists, stop
	sent        atomic.Int64
	killed      atomic.Bool
}

// NewClient builds a client: rps requests per second, no redirects
// followed automatically (each hop is checked against the scope).
func NewClient(s Scope, rps float64, maxRequests int64) *Client {
	return &Client{
		HTTP: &http.Client{
			Timeout:       15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		Scope: s, Limiter: rate.NewLimiter(rate.Limit(rps), 1), MaxRequests: maxRequests,
	}
}

// Kill trips the kill switch.
func (c *Client) Kill() { c.killed.Store(true) }

// Sent is the number of requests made.
func (c *Client) Sent() int64 { return c.sent.Load() }

// Response is a fetched page.
type Response struct {
	URL    *url.URL
	Status int
	Header http.Header
	Body   string
	Took   time.Duration
}

const maxBody = 2 << 20

// Do sends req if it is in scope and the budget allows.
func (c *Client) Do(ctx context.Context, method string, u *url.URL, form url.Values) (*Response, error) {
	if c.killed.Load() {
		return nil, ErrKilled
	}
	if c.KillFile != "" {
		if _, err := os.Stat(c.KillFile); err == nil {
			c.Kill()
			return nil, ErrKilled
		}
	}
	if !c.Scope.Allows(u) {
		return nil, errOutOfScope
	}
	if c.MaxRequests > 0 && c.sent.Add(1) > c.MaxRequests {
		return nil, ErrBudget
	} else if c.MaxRequests <= 0 {
		c.sent.Add(1)
	}
	if err := c.Limiter.Wait(ctx); err != nil {
		return nil, err
	}
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	start := time.Now()
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, err
	}
	return &Response{URL: u, Status: resp.StatusCode, Header: resp.Header, Body: string(b), Took: time.Since(start)}, nil
}

var errOutOfScope = errors.New("dast: out of scope")

// Form is a discovered HTML form.
type Form struct {
	Action *url.URL
	Method string
	Fields []string
}

// Page is a crawled page with its discovered inputs.
type Page struct {
	*Response
	Params []string // query parameter names
	Forms  []Form
}

var (
	hrefRE   = regexp.MustCompile(`(?i)<a\b[^>]*?\bhref\s*=\s*["']([^"'#]+)`)
	formRE   = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	actionRE = regexp.MustCompile(`(?i)\baction\s*=\s*["']([^"']*)["']`)
	methodRE = regexp.MustCompile(`(?i)\bmethod\s*=\s*["']?(\w+)`)
	inputRE  = regexp.MustCompile(`(?i)<(?:input|textarea|select)\b[^>]*?\bname\s*=\s*["']([^"']+)["']`)
)

// Crawl does a breadth-first crawl from start, up to maxPages pages and
// maxDepth links deep. Only GET requests are made.
func Crawl(ctx context.Context, c *Client, start *url.URL, maxPages, maxDepth int) ([]Page, error) {
	type item struct {
		u     *url.URL
		depth int
	}
	seen := map[string]bool{key(start): true}
	queue := []item{{start, 0}}
	var pages []Page
	for len(queue) > 0 && len(pages) < maxPages {
		it := queue[0]
		queue = queue[1:]
		resp, err := c.Do(ctx, http.MethodGet, it.u, nil)
		if errors.Is(err, ErrKilled) || errors.Is(err, ErrBudget) || ctx.Err() != nil {
			return pages, err
		}
		if err != nil {
			continue
		}
		p := Page{Response: resp}
		for name := range it.u.Query() {
			p.Params = append(p.Params, name)
		}
		sort.Strings(p.Params)
		// Follow an in-scope redirect as a new link.
		if loc := resp.Header.Get("Location"); loc != "" {
			if nu, err := it.u.Parse(loc); err == nil && c.Scope.Allows(nu) && !seen[key(nu)] {
				seen[key(nu)] = true
				queue = append(queue, item{nu, it.depth + 1})
			}
		}
		if strings.Contains(resp.Header.Get("Content-Type"), "html") {
			p.Forms = forms(it.u, resp.Body)
			if it.depth < maxDepth {
				for _, m := range hrefRE.FindAllStringSubmatch(resp.Body, -1) {
					nu, err := it.u.Parse(strings.TrimSpace(m[1]))
					if err != nil || !c.Scope.Allows(nu) {
						continue
					}
					nu.Fragment = ""
					if !seen[key(nu)] {
						seen[key(nu)] = true
						queue = append(queue, item{nu, it.depth + 1})
					}
				}
			}
		}
		pages = append(pages, p)
	}
	return pages, nil
}

// key dedupes URLs by path and parameter names (not values), so
// /item?id=1 and /item?id=2 are crawled once.
func key(u *url.URL) string {
	names := make([]string, 0, len(u.Query()))
	for n := range u.Query() {
		names = append(names, n)
	}
	sort.Strings(names)
	return u.Scheme + "://" + u.Host + u.EscapedPath() + "?" + strings.Join(names, "&")
}

func forms(base *url.URL, body string) []Form {
	var out []Form
	for _, m := range formRE.FindAllStringSubmatch(body, 20) {
		f := Form{Method: http.MethodGet, Action: base}
		if a := actionRE.FindStringSubmatch(m[1]); a != nil && a[1] != "" {
			if u, err := base.Parse(a[1]); err == nil {
				f.Action = u
			}
		}
		if mm := methodRE.FindStringSubmatch(m[1]); mm != nil {
			f.Method = strings.ToUpper(mm[1])
		}
		for _, in := range inputRE.FindAllStringSubmatch(m[2], 50) {
			f.Fields = append(f.Fields, in[1])
		}
		out = append(out, f)
	}
	return out
}
