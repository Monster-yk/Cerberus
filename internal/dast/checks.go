package dast

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/Monster-yk/cerberus/internal/finding"
)

// Confidence of an alert.
const (
	Tentative = "tentative" // heuristic; verify by hand
	Firm      = "firm"      // strong evidence
	Certain   = "certain"   // the probe proved it
)

// Alert is one DAST result.
type Alert struct {
	Rule       Check
	URL        string
	Param      string
	Evidence   string
	Confidence string
}

// Check describes one check.
type Check struct {
	ID, Title, Severity, CWE, Remediation string
	Active                                bool
}

// Checks is the catalogue.
var Checks = map[string]Check{}

func check(id, title, sev, cwe, fix string, active bool) Check {
	c := Check{id, title, sev, cwe, fix, active}
	Checks[id] = c
	return c
}

var (
	cCSP      = check("dast.missing-csp", "No Content-Security-Policy", finding.Medium, "CWE-693", "Send a Content-Security-Policy header (start with default-src 'self').", false)
	cHSTS     = check("dast.missing-hsts", "No Strict-Transport-Security", finding.Medium, "CWE-319", "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses.", false)
	cFrame    = check("dast.clickjacking", "Page can be framed (clickjacking)", finding.Medium, "CWE-1021", "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'.", false)
	cNoSniff  = check("dast.missing-nosniff", "No X-Content-Type-Options", finding.Low, "CWE-693", "Send X-Content-Type-Options: nosniff.", false)
	cCookie   = check("dast.insecure-cookie", "Cookie without Secure/HttpOnly/SameSite", finding.Medium, "CWE-614", "Set Secure, HttpOnly and SameSite=Lax (or Strict) on session cookies.", false)
	cVersion  = check("dast.version-disclosure", "Server version disclosed", finding.Low, "CWE-200", "Remove version numbers from Server and X-Powered-By headers.", false)
	cCORS     = check("dast.cors-misconfig", "CORS allows any origin with credentials", finding.High, "CWE-942", "Reflect only allow-listed origins; never combine a wildcard or reflected origin with Allow-Credentials.", false)
	cErrors   = check("dast.error-disclosure", "Stack trace or debug output in response", finding.Medium, "CWE-209", "Return generic error pages; log details server-side.", false)
	cDirList  = check("dast.directory-listing", "Directory listing enabled", finding.Low, "CWE-548", "Disable autoindex / directory browsing.", false)
	cXSS      = check("dast.reflected-xss", "Reflected input not encoded (XSS)", finding.High, "CWE-79", "HTML-encode output by context; use a templating engine that escapes by default.", true)
	cSQLi     = check("dast.sql-error", "SQL error triggered by input (possible SQL injection)", finding.High, "CWE-89", "Use parameterised queries; never build SQL with string concatenation.", true)
	cRedirect = check("dast.open-redirect", "Open redirect", finding.Medium, "CWE-601", "Redirect only to relative paths or an allow-list of hosts.", true)
)

// Passive inspects a response without sending anything.
func Passive(p Page) []Alert {
	var out []Alert
	h := p.Header
	u := p.URL.String()
	add := func(c Check, ev, conf string) {
		out = append(out, Alert{Rule: c, URL: u, Evidence: ev, Confidence: conf})
	}
	html := strings.Contains(h.Get("Content-Type"), "html")
	csp := h.Get("Content-Security-Policy")
	if html && csp == "" {
		add(cCSP, "no Content-Security-Policy header", Certain)
	}
	if p.URL.Scheme == "https" && h.Get("Strict-Transport-Security") == "" {
		add(cHSTS, "no Strict-Transport-Security header", Certain)
	}
	if html && h.Get("X-Frame-Options") == "" && !strings.Contains(csp, "frame-ancestors") {
		add(cFrame, "neither X-Frame-Options nor CSP frame-ancestors", Firm)
	}
	if !strings.EqualFold(h.Get("X-Content-Type-Options"), "nosniff") {
		add(cNoSniff, "X-Content-Type-Options is not nosniff", Certain)
	}
	for _, sc := range h.Values("Set-Cookie") {
		l := strings.ToLower(sc)
		var miss []string
		if p.URL.Scheme == "https" && !strings.Contains(l, "; secure") {
			miss = append(miss, "Secure")
		}
		if !strings.Contains(l, "httponly") {
			miss = append(miss, "HttpOnly")
		}
		if !strings.Contains(l, "samesite") {
			miss = append(miss, "SameSite")
		}
		if len(miss) > 0 {
			name, _, _ := strings.Cut(sc, "=")
			add(cCookie, fmt.Sprintf("cookie %s lacks %s", name, strings.Join(miss, ", ")), Certain)
		}
	}
	for _, k := range []string{"Server", "X-Powered-By", "X-AspNet-Version"} {
		if v := h.Get(k); versionRE.MatchString(v) {
			add(cVersion, k+": "+v, Certain)
		}
	}
	if ao := h.Get("Access-Control-Allow-Origin"); (ao == "*" || ao == "null") && strings.EqualFold(h.Get("Access-Control-Allow-Credentials"), "true") {
		add(cCORS, "Access-Control-Allow-Origin: "+ao+" with credentials", Firm)
	}
	if m := errorRE.FindString(p.Body); m != "" {
		add(cErrors, snippet(m), Firm)
	}
	if dirRE.MatchString(p.Body) {
		add(cDirList, "page looks like a directory index", Firm)
	}
	return out
}

var (
	versionRE = regexp.MustCompile(`\d+\.\d+`)
	errorRE   = regexp.MustCompile(`(Traceback \(most recent call last\)|at [\w.$]+\([\w]+\.java:\d+\)|goroutine \d+ \[running\]|Exception in thread|<b>(?:Fatal|Parse) error</b>:|Microsoft OLE DB Provider|Whitelabel Error Page|DEBUG = True)`)
	dirRE     = regexp.MustCompile(`(?i)<title>\s*(Index of /|Directory listing for /)`)
	sqlErrRE  = regexp.MustCompile(`(?i)(SQL syntax.*MySQL|Warning.*mysqli?_|valid MySQL result|PostgreSQL.*ERROR|pg_query\(\)|unterminated quoted string|syntax error at or near|ORA-\d{5}|Microsoft SQL Server|Unclosed quotation mark|SQLite3?::|SQLITE_ERROR|sqlite3\.OperationalError|near ".*": syntax error)`)
)

func snippet(s string) string {
	if len(s) > 120 {
		return s[:120] + "…"
	}
	return s
}

// marker returns a unique, harmless probe string.
func marker() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return "cerb" + hex.EncodeToString(b)
}

var redirectParams = map[string]bool{"url": true, "redirect": true, "redirect_uri": true, "redirect_url": true, "next": true, "return": true, "returnto": true, "return_to": true, "returnurl": true, "goto": true, "dest": true, "destination": true, "continue": true, "target": true}

// Active runs the safe probes against one page's query parameters. Only
// GET requests with modified query values are sent: no form submission,
// no payload that could change data or execute anything. Returns early
// on the kill switch or budget.
func Active(ctx context.Context, c *Client, p Page) ([]Alert, error) {
	var out []Alert
	for _, param := range p.Params {
		probe := func(val string) (*Response, error) {
			u := *p.URL
			q := u.Query()
			q.Set(param, val)
			u.RawQuery = q.Encode()
			return c.Do(ctx, http.MethodGet, &u, nil)
		}
		stop := func(err error) bool {
			return errors.Is(err, ErrKilled) || errors.Is(err, ErrBudget) || ctx.Err() != nil
		}

		// Reflected XSS: a marker wrapped in an inert tag-like string. If
		// "<marker" comes back unencoded, the context allows markup.
		m := marker()
		r, err := probe(m + `"'<` + m + `>`)
		if stop(err) {
			return out, err
		}
		if err == nil && strings.Contains(r.Header.Get("Content-Type"), "html") {
			switch {
			case strings.Contains(r.Body, "<"+m+">"):
				out = append(out, Alert{Rule: cXSS, URL: p.URL.String(), Param: param, Evidence: "<" + m + "> reflected unencoded", Confidence: Firm})
			case strings.Contains(r.Body, m+`"'`):
				out = append(out, Alert{Rule: cXSS, URL: p.URL.String(), Param: param, Evidence: "quotes reflected unencoded (attribute context)", Confidence: Tentative})
			}
		}

		// SQL error: a lone quote, compared against the baseline page.
		if !sqlErrRE.MatchString(p.Body) {
			r, err := probe(p.URL.Query().Get(param) + "'")
			if stop(err) {
				return out, err
			}
			if err == nil {
				if e := sqlErrRE.FindString(r.Body); e != "" {
					// Confirm: a balanced quote pair should not error.
					r2, err2 := probe(p.URL.Query().Get(param) + "''")
					conf := Tentative
					if err2 == nil && !sqlErrRE.MatchString(r2.Body) {
						conf = Firm
					}
					out = append(out, Alert{Rule: cSQLi, URL: p.URL.String(), Param: param, Evidence: snippet(e), Confidence: conf})
				}
			}
		}

		// Open redirect: only for redirect-looking parameter names.
		if redirectParams[strings.ToLower(param)] {
			r, err := probe("https://cerberus-redirect-check.invalid/" + m)
			if stop(err) {
				return out, err
			}
			if err == nil && r.Status >= 300 && r.Status < 400 {
				if lu, err := url.Parse(r.Header.Get("Location")); err == nil && lu.Hostname() == "cerberus-redirect-check.invalid" {
					out = append(out, Alert{Rule: cRedirect, URL: p.URL.String(), Param: param, Evidence: "Location: " + lu.String(), Confidence: Certain})
				}
			}
		}
	}
	return out, nil
}

// Findings converts alerts into findings: File is the URL path, Snippet
// the evidence. Passive header alerts are collapsed to one per check and
// host (a missing header on 300 pages is one problem).
func Findings(alerts []Alert) []finding.Finding {
	seen := map[string]bool{}
	var out []finding.Finding
	for _, a := range alerts {
		u, _ := url.Parse(a.URL)
		k := a.Rule.ID + "|" + u.Host + "|" + a.Param
		if a.Rule.Active || a.Rule.ID == cErrors.ID || a.Rule.ID == cDirList.ID {
			k += "|" + u.Path
		}
		if seen[k] {
			continue
		}
		seen[k] = true
		msg := fmt.Sprintf("%s (confidence: %s).", a.Evidence, a.Confidence)
		if a.Param != "" {
			msg = fmt.Sprintf("Parameter %q: %s", a.Param, msg)
		}
		sev := a.Rule.Severity
		if a.Confidence == Tentative && finding.Rank(sev) > finding.Rank(finding.Medium) {
			sev = finding.Medium
		}
		out = append(out, finding.Finding{
			Scanner: "dast", RuleID: a.Rule.ID, Title: a.Rule.Title, Severity: sev,
			File: u.Host + u.EscapedPath(), StartLine: 1, EndLine: 1, Snippet: snippet(a.Evidence),
			Message: msg + " URL: " + a.URL, Remediation: a.Rule.Remediation, CWE: a.Rule.CWE,
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return finding.Rank(out[i].Severity) > finding.Rank(out[j].Severity) })
	finding.AssignFingerprints(out)
	return out
}
