// Package cvss computes CVSS v3.x base scores from vector strings, following
// the FIRST specification (https://www.first.org/cvss/v3.1/specification-document).
package cvss

import (
	"fmt"
	"math"
	"strings"
)

var weights = map[string]map[string]float64{
	"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
	"AC": {"L": 0.77, "H": 0.44},
	"UI": {"N": 0.85, "R": 0.62},
	"C":  {"H": 0.56, "L": 0.22, "N": 0},
	"I":  {"H": 0.56, "L": 0.22, "N": 0},
	"A":  {"H": 0.56, "L": 0.22, "N": 0},
}

// Score is a parsed vector and its base score.
type Score struct {
	Vector string
	Base   float64
}

// Severity is the qualitative rating of the base score.
func (s Score) Severity() string { return Rating(s.Base) }

// Rating maps a score to none/low/medium/high/critical.
func Rating(score float64) string {
	switch {
	case score == 0:
		return "none"
	case score < 4:
		return "low"
	case score < 7:
		return "medium"
	case score < 9:
		return "high"
	}
	return "critical"
}

// Parse computes the base score of a CVSS:3.0 or CVSS:3.1 vector.
func Parse(vector string) (Score, error) {
	parts := strings.Split(strings.TrimSpace(vector), "/")
	if len(parts) == 0 || (parts[0] != "CVSS:3.1" && parts[0] != "CVSS:3.0") {
		return Score{}, fmt.Errorf("cvss: unsupported vector %q", vector)
	}
	m := map[string]string{}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if !ok {
			return Score{}, fmt.Errorf("cvss: bad metric %q", p)
		}
		if _, dup := m[k]; dup {
			return Score{}, fmt.Errorf("cvss: duplicate metric %s", k)
		}
		m[k] = v
	}
	for _, k := range []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"} {
		if _, ok := m[k]; !ok {
			return Score{}, fmt.Errorf("cvss: missing base metric %s", k)
		}
	}
	scope := m["S"]
	if scope != "U" && scope != "C" {
		return Score{}, fmt.Errorf("cvss: bad scope %q", scope)
	}
	val := func(k string) (float64, error) {
		w, ok := weights[k][m[k]]
		if !ok {
			return 0, fmt.Errorf("cvss: bad value %s:%s", k, m[k])
		}
		return w, nil
	}
	var pr float64
	switch m["PR"] {
	case "N":
		pr = 0.85
	case "L":
		pr = map[string]float64{"U": 0.62, "C": 0.68}[scope]
	case "H":
		pr = map[string]float64{"U": 0.27, "C": 0.5}[scope]
	default:
		return Score{}, fmt.Errorf("cvss: bad value PR:%s", m["PR"])
	}
	var ws [6]float64
	for i, k := range []string{"AV", "AC", "UI", "C", "I", "A"} {
		w, err := val(k)
		if err != nil {
			return Score{}, err
		}
		ws[i] = w
	}
	av, ac, ui, c, in, a := ws[0], ws[1], ws[2], ws[3], ws[4], ws[5]

	iss := 1 - (1-c)*(1-in)*(1-a)
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	exploitability := 8.22 * av * ac * pr * ui
	var base float64
	switch {
	case impact <= 0:
		base = 0
	case scope == "U":
		base = roundup(math.Min(impact+exploitability, 10))
	default:
		base = roundup(math.Min(1.08*(impact+exploitability), 10))
	}
	return Score{Vector: vector, Base: base}, nil
}

// roundup is the spec's Roundup: the smallest one-decimal number >= x,
// computed on integers to avoid floating-point surprises.
func roundup(x float64) float64 {
	i := int64(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return float64(i/10000+1) / 10
}
