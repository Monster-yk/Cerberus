package llm

import (
	"regexp"
	"strings"

	"github.com/Monster-yk/cerberus/internal/scanner/secrets"
)

var (
	secretScanner = secrets.New(nil)
	emailRE       = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	urlCredRE     = regexp.MustCompile(`([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@`)
	ipRE          = regexp.MustCompile(`\b(?:10|127|172\.(?:1[6-9]|2\d|3[01])|192\.168)(?:\.\d{1,3}){2,3}\b`)
	assignRE      = regexp.MustCompile(`(?i)((?:password|passwd|secret|token|api_?key|auth|credential|private_?key)[\w-]*\s*[:=]\s*)(["'][^"'\n]{4,}["']|[^\s,;]{6,})`)
	longTokenRE   = regexp.MustCompile(`[A-Za-z0-9+/_\-]{32,}={0,2}`)
	homeRE        = regexp.MustCompile(`(/home/|/Users/|C:\\Users\\)[^/\\\s]+`)
)

// Redact removes what should not leave the process: anything the secret
// rules recognise, credential-looking assignments, long random-looking
// tokens, credentials in URLs, e-mail addresses and private IPs.
func Redact(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if len(secretScanner.ScanLine([]byte(l))) > 0 {
			lines[i] = "[line redacted: contains a secret]"
			continue
		}
		l = urlCredRE.ReplaceAllString(l, "${1}[REDACTED]@")
		l = assignRE.ReplaceAllString(l, "${1}[REDACTED]")
		l = longTokenRE.ReplaceAllStringFunc(l, func(m string) string {
			if secrets.Entropy(m) >= 4.0 {
				return "[REDACTED]"
			}
			return m
		})
		l = emailRE.ReplaceAllString(l, "[email]")
		l = ipRE.ReplaceAllString(l, "[private-ip]")
		lines[i] = l
	}
	return strings.Join(lines, "\n")
}

// RedactPath strips user names from absolute paths.
func RedactPath(p string) string { return homeRE.ReplaceAllString(p, "${1}[user]") }
