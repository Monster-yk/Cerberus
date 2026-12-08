// Package version compares package versions the way each ecosystem does.
// String order is wrong ("1.10.0" < "1.9.0"); these comparators are not.
package version

import (
	"math/big"
	"strings"
)

// Compare returns -1, 0 or +1 comparing a and b under ecosystem's rules.
// Ecosystems use OSV names: Go, npm, PyPI, Maven, crates.io, NuGet, ...
func Compare(ecosystem, a, b string) int {
	switch ecosystem {
	case "PyPI":
		return comparePEP440(a, b)
	case "Maven":
		return compareMaven(a, b)
	case "Debian", "Ubuntu":
		return CompareDpkg(a, b)
	case "Alpine":
		return CompareApk(a, b)
	default:
		return CompareSemver(a, b)
	}
}

// Less is Compare(...) < 0.
func Less(ecosystem, a, b string) bool { return Compare(ecosystem, a, b) < 0 }

// ---- SemVer (npm, Go, Cargo, NuGet and the fallback) ----

// CompareSemver compares semantic versions leniently: a leading "v" and
// build metadata ("+incompatible", "+build.5") are ignored, missing minor
// or patch parts count as 0, and pre-releases sort before the release.
func CompareSemver(a, b string) int {
	ac, ap := splitSemver(a)
	bc, bp := splitSemver(b)
	for i := 0; i < max(len(ac), len(bc)); i++ {
		if c := cmpNum(part(ac, i), part(bc, i)); c != 0 {
			return c
		}
	}
	switch {
	case ap == "" && bp == "":
		return 0
	case ap == "":
		return 1
	case bp == "":
		return -1
	}
	return comparePrerelease(ap, bp)
}

func splitSemver(v string) (core []string, pre string) {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	if i := strings.IndexByte(v, '-'); i >= 0 {
		v, pre = v[:i], v[i+1:]
	}
	return strings.Split(v, "."), pre
}

func part(p []string, i int) string {
	if i < len(p) {
		return p[i]
	}
	return "0"
}

func comparePrerelease(a, b string) int {
	ap, bp := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < min(len(ap), len(bp)); i++ {
		an, bn := isNum(ap[i]), isNum(bp[i])
		var c int
		switch {
		case an && bn:
			c = cmpNum(ap[i], bp[i])
		case an:
			c = -1 // numeric identifiers sort before alphanumeric
		case bn:
			c = 1
		default:
			c = strings.Compare(ap[i], bp[i])
		}
		if c != 0 {
			return c
		}
	}
	return cmpInt(len(ap), len(bp))
}

func isNum(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// cmpNum compares decimal strings of any length; non-numbers compare as text after numbers.
func cmpNum(a, b string) int {
	an, bn := isNum(a), isNum(b)
	switch {
	case an && bn:
		a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
		if len(a) != len(b) {
			return cmpInt(len(a), len(b))
		}
		return strings.Compare(a, b)
	case an:
		return 1
	case bn:
		return -1
	}
	return strings.Compare(a, b)
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// ---- PEP 440 (PyPI) ----

type pep440 struct {
	epoch   *big.Int
	release []string
	preKind int // 0 a, 1 b, 2 rc, 3 none
	preNum  string
	post    string // "" = none
	dev     string // "" = none
	hasDev  bool
	hasPost bool
	local   string
}

func parsePEP440(v string) pep440 {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "v")
	p := pep440{epoch: big.NewInt(0), preKind: 3}
	if i := strings.IndexByte(v, '+'); i >= 0 {
		p.local, v = v[i+1:], v[:i]
	}
	if i := strings.IndexByte(v, '!'); i >= 0 {
		p.epoch.SetString(v[:i], 10)
		v = v[i+1:]
	}
	// release: digits and dots
	i := 0
	for i < len(v) && (v[i] >= '0' && v[i] <= '9' || v[i] == '.') {
		i++
	}
	p.release = strings.Split(strings.Trim(v[:i], "."), ".")
	rest := strings.TrimLeft(v[i:], ".-_")
	for rest != "" {
		word, num, tail := nextToken(rest)
		switch word {
		case "a", "alpha":
			p.preKind, p.preNum = 0, num
		case "b", "beta":
			p.preKind, p.preNum = 1, num
		case "rc", "c", "pre", "preview":
			p.preKind, p.preNum = 2, num
		case "post", "rev", "r", "":
			p.hasPost, p.post = true, num
		case "dev":
			p.hasDev, p.dev = true, num
		}
		rest = strings.TrimLeft(tail, ".-_")
	}
	// trailing zeros do not matter: 1.0 == 1.0.0
	for len(p.release) > 1 && strings.TrimLeft(p.release[len(p.release)-1], "0") == "" {
		p.release = p.release[:len(p.release)-1]
	}
	return p
}

func nextToken(s string) (word, num, rest string) {
	i := 0
	for i < len(s) && s[i] >= 'a' && s[i] <= 'z' {
		i++
	}
	word = s[:i]
	s = strings.TrimLeft(s[i:], ".-_")
	j := 0
	for j < len(s) && s[j] >= '0' && s[j] <= '9' {
		j++
	}
	num = s[:j]
	if num == "" {
		num = "0"
	}
	if word == "" && j == 0 {
		return "?", "0", s[min(1, len(s)):] // skip an unknown byte
	}
	return word, num, s[j:]
}

func comparePEP440(a, b string) int {
	x, y := parsePEP440(a), parsePEP440(b)
	if c := x.epoch.Cmp(y.epoch); c != 0 {
		return c
	}
	for i := 0; i < max(len(x.release), len(y.release)); i++ {
		if c := cmpNum(part(x.release, i), part(y.release, i)); c != 0 {
			return c
		}
	}
	// A dev release of a final version (1.0.dev1) sorts before its pre-releases.
	xk, yk := x.sortPre(), y.sortPre()
	if c := cmpInt(xk, yk); c != 0 {
		return c
	}
	if x.preKind < 3 && y.preKind < 3 {
		if c := cmpNum(x.preNum, y.preNum); c != 0 {
			return c
		}
	}
	if c := cmpBool(x.hasPost, y.hasPost); c != 0 {
		return c
	}
	if c := cmpNum(x.post, y.post); x.hasPost && c != 0 {
		return c
	}
	if x.hasDev != y.hasDev {
		if x.hasDev {
			return -1
		}
		return 1
	}
	if c := cmpNum(x.dev, y.dev); x.hasDev && c != 0 {
		return c
	}
	return strings.Compare(x.local, y.local)
}

// sortPre ranks the pre-release phase: dev-only < a < b < rc < final.
func (p pep440) sortPre() int {
	if p.preKind == 3 && p.hasDev && !p.hasPost {
		return -1
	}
	return p.preKind
}

func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// ---- Maven ----

var mavenQualifiers = map[string]int{
	"alpha": 1, "a": 1, "beta": 2, "b": 2, "milestone": 3, "m": 3, "rc": 4, "cr": 4,
	"snapshot": 5, "": 6, "ga": 6, "final": 6, "release": 6, "sp": 7,
}

type mavenItem struct {
	num  string
	qual string
	isN  bool
}

func parseMaven(v string) []mavenItem {
	v = strings.ToLower(strings.TrimSpace(v))
	var items []mavenItem
	var cur strings.Builder
	digit := false
	flush := func() {
		s := cur.String()
		cur.Reset()
		if s == "" {
			return
		}
		if digit {
			items = append(items, mavenItem{num: s, isN: true})
		} else {
			items = append(items, mavenItem{qual: s})
		}
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c == '.' || c == '-' || c == '_':
			flush()
		case c >= '0' && c <= '9':
			if !digit {
				flush()
			}
			digit = true
			cur.WriteByte(c)
		default:
			if digit {
				flush()
			}
			digit = false
			cur.WriteByte(c)
		}
	}
	flush()
	// Trim trailing "null" items (0, "", ga, final, release).
	for len(items) > 0 {
		last := items[len(items)-1]
		if (last.isN && strings.TrimLeft(last.num, "0") == "") || (!last.isN && mavenQualifiers[last.qual] == 6) {
			items = items[:len(items)-1]
			continue
		}
		break
	}
	return items
}

func compareMaven(a, b string) int {
	x, y := parseMaven(a), parseMaven(b)
	for i := 0; i < max(len(x), len(y)); i++ {
		var xi, yi *mavenItem
		if i < len(x) {
			xi = &x[i]
		}
		if i < len(y) {
			yi = &y[i]
		}
		if c := cmpMavenItem(xi, yi); c != 0 {
			return c
		}
	}
	return 0
}

func cmpMavenItem(x, y *mavenItem) int {
	switch {
	case x == nil && y == nil:
		return 0
	case x == nil:
		return -cmpMavenItem(y, nil)
	case y == nil:
		if x.isN {
			return cmpNum(x.num, "0")
		}
		return cmpInt(qualRank(x.qual), 6)
	case x.isN && y.isN:
		return cmpNum(x.num, y.num)
	case x.isN:
		return 1 // numbers are newer than qualifiers
	case y.isN:
		return -1
	}
	if c := cmpInt(qualRank(x.qual), qualRank(y.qual)); c != 0 {
		return c
	}
	return strings.Compare(x.qual, y.qual)
}

func qualRank(q string) int {
	if r, ok := mavenQualifiers[q]; ok {
		return r
	}
	return 0 // unknown qualifiers sort before alpha... but after "" handling via strings.Compare
}
