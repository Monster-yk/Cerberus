// Package dast is a deliberately polite dynamic scanner. It only touches
// hosts on an explicit allow-list whose owner proved control (a file under
// /.well-known or a DNS TXT record), rate-limits every request, sends
// only non-destructive probes, and stops the moment its kill switch trips.
// Read docs/dast-ethics.md before pointing it at anything.
package dast

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Scope is the set of URLs the scanner may request.
type Scope struct {
	// Hosts are exact host names or "*.example.com" wildcards (which do
	// not match example.com itself). Ports are ignored.
	Hosts []string
	// PathPrefix, if set, restricts requests to paths under it.
	PathPrefix string
	// Exclude are path prefixes never requested (logout, delete, admin...).
	Exclude []string
}

// DefaultExclude keeps the crawler away from links that change state.
var DefaultExclude = []string{"/logout", "/signout", "/sign-out", "/delete", "/remove", "/reset", "/unsubscribe"}

// Allows reports whether u is in scope.
func (s Scope) Allows(u *url.URL) bool {
	if u == nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	ok := false
	for _, h := range s.Hosts {
		h = strings.ToLower(h)
		if h == host || (strings.HasPrefix(h, "*.") && strings.HasSuffix(host, h[1:])) {
			ok = true
			break
		}
	}
	if !ok {
		return false
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	if s.PathPrefix != "" && !strings.HasPrefix(p, s.PathPrefix) {
		return false
	}
	lp := strings.ToLower(p)
	for _, x := range append(DefaultExclude, s.Exclude...) {
		if hasSegment(lp, strings.ToLower(x)) {
			return false
		}
	}
	return true
}

// VerificationToken is the value an owner publishes to authorise scans of
// host by one organisation: hex(HMAC-SHA256(secret, org + "|" + host))[:32].
func VerificationToken(secret []byte, org, host string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(org + "|" + strings.ToLower(host)))
	return hex.EncodeToString(m.Sum(nil))[:32]
}

// ErrNotVerified means neither proof of ownership was found.
var ErrNotVerified = errors.New("dast: ownership of the target is not verified")

// Verifier checks ownership proofs.
type Verifier struct {
	HTTP     *http.Client
	LookupTX func(ctx context.Context, name string) ([]string, error) // nil = net.DefaultResolver
}

// WellKnownPath is where the file proof lives.
const WellKnownPath = "/.well-known/cerberus-verification.txt"

// Verify accepts either proof: the token in WellKnownPath on the target's
// origin, or a TXT record "cerberus-verification=<token>" on the host or
// on _cerberus.<host>. Loopback targets (a local lab) need no proof.
func (v Verifier) Verify(ctx context.Context, target *url.URL, token string) (string, error) {
	host := target.Hostname()
	if IsLoopback(host) {
		return "loopback", nil
	}
	if token == "" {
		return "", ErrNotVerified
	}
	lookup := v.LookupTX
	if lookup == nil {
		lookup = net.DefaultResolver.LookupTXT
	}
	for _, name := range []string{"_cerberus." + host, host} {
		recs, err := lookup(ctx, name)
		if err != nil {
			continue
		}
		for _, r := range recs {
			if strings.TrimSpace(r) == "cerberus-verification="+token {
				return "dns:" + name, nil
			}
		}
	}
	c := v.HTTP
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	u := url.URL{Scheme: target.Scheme, Host: target.Host, Path: WellKnownPath}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := c.Do(req)
	if err == nil {
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode == http.StatusOK && strings.Contains(string(b), token) {
			return "file:" + u.String(), nil
		}
	}
	return "", fmt.Errorf("%w: publish %q at %s or as a TXT record on _cerberus.%s", ErrNotVerified, token, u.String(), host)
}

// IsLoopback reports whether host is localhost or a loopback address.
func IsLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// hasSegment reports whether seg ("/logout") occurs in p as whole path
// segments: /logout, /app/logout, /logout/all, but not /logouts.
func hasSegment(p, seg string) bool {
	for i := 0; ; {
		j := strings.Index(p[i:], seg)
		if j < 0 {
			return false
		}
		end := i + j + len(seg)
		if end == len(p) || p[end] == '/' {
			return true
		}
		i += j + 1
	}
}
