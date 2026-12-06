package secrets

import (
	"math"
	"strings"
)

// Entropy is the Shannon entropy of s in bits per character:
// H = -Σ p(c)·log2 p(c) over the distinct characters c of s.
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	h := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// stopwords mark obvious placeholders and documentation values.
var stopwords = []string{
	"example", "sample", "dummy", "placeholder", "changeme", "change_me", "change-me",
	"your_", "your-", "yourkey", "redacted", "xxxx", "****", "<", ">", "${", "{{", "%s",
	"process.env", "os.getenv", "getenv(", "env[", "secret_here", "insert", "todo", "fake",
	"notreal", "not_real", "not-real",
}

// isPlaceholder reports values that are clearly not real secrets.
func isPlaceholder(secret string) bool {
	l := strings.ToLower(secret)
	for _, w := range stopwords {
		if strings.Contains(l, w) {
			return true
		}
	}
	// One character making up most of the value: "aaaaaaaa", "00000000".
	var counts [256]int
	most := 0
	for i := 0; i < len(secret); i++ {
		counts[secret[i]]++
		most = max(most, counts[secret[i]])
	}
	if most*2 > len(secret) {
		return true
	}
	// Strictly sequential runs like "abcdefgh" or "12345678".
	seq := true
	for i := 1; i < len(l); i++ {
		if l[i] != l[i-1]+1 {
			seq = false
			break
		}
	}
	return seq && len(l) >= 6
}
