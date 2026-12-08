package version

import (
	"strings"
)

// ---- dpkg (Debian, Ubuntu) ----

// CompareDpkg implements deb-version(7) ordering: [epoch:]upstream[-revision],
// where "~" sorts before everything, even the end of the string.
func CompareDpkg(a, b string) int {
	ea, ua, ra := splitDpkg(a)
	eb, ub, rb := splitDpkg(b)
	if c := cmpNum(ea, eb); c != 0 {
		return c
	}
	if c := dpkgPart(ua, ub); c != 0 {
		return c
	}
	return dpkgPart(ra, rb)
}

func splitDpkg(v string) (epoch, upstream, revision string) {
	epoch = "0"
	if i := strings.IndexByte(v, ':'); i >= 0 {
		epoch, v = v[:i], v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

func dpkgOrder(c byte) int {
	switch {
	case c == '~':
		return -1
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		return int(c)
	case c == 0:
		return 0
	default:
		return int(c) + 256
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func dpkgPart(a, b string) int {
	for a != "" || b != "" {
		// Non-digit prefix, compared with dpkg's character order.
		for (a != "" && !isDigit(a[0])) || (b != "" && !isDigit(b[0])) {
			var ca, cb byte
			if a != "" && !isDigit(a[0]) {
				ca = a[0]
			}
			if b != "" && !isDigit(b[0]) {
				cb = b[0]
			}
			if oa, ob := dpkgOrder(ca), dpkgOrder(cb); oa != ob {
				return cmpInt(oa, ob)
			}
			if ca != 0 {
				a = a[1:]
			}
			if cb != 0 {
				b = b[1:]
			}
		}
		// Digit run, compared numerically.
		i, j := 0, 0
		for i < len(a) && isDigit(a[i]) {
			i++
		}
		for j < len(b) && isDigit(b[j]) {
			j++
		}
		if c := cmpNum(orZero(a[:i]), orZero(b[:j])); c != 0 {
			return c
		}
		a, b = a[i:], b[j:]
	}
	return 0
}

func orZero(s string) string {
	if s == "" {
		return "0"
	}
	return s
}

// ---- apk (Alpine) ----

var apkSuffix = map[string]int{"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "": 0, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}

type apkVer struct {
	nums    []string
	letter  byte
	suffix  []apkSuf
	release string
}

type apkSuf struct {
	rank int
	num  string
}

func parseApk(v string) apkVer {
	var r apkVer
	if i := strings.LastIndex(v, "-r"); i >= 0 {
		r.release, v = v[i+2:], v[:i]
	}
	main, sufs, _ := strings.Cut(v, "_")
	for _, p := range strings.Split(main, ".") {
		if p != "" && !isDigit(p[len(p)-1]) {
			r.letter, p = p[len(p)-1], p[:len(p)-1]
		}
		r.nums = append(r.nums, orZero(p))
	}
	if sufs != "" {
		for _, s := range strings.Split(sufs, "_") {
			i := len(s)
			for i > 0 && isDigit(s[i-1]) {
				i--
			}
			r.suffix = append(r.suffix, apkSuf{apkSuffix[s[:i]], orZero(s[i:])})
		}
	}
	return r
}

// CompareApk orders Alpine package versions: numbers, an optional letter,
// _alpha/_beta/_pre/_rc (before release) or _p/_git/... (after), then -rN.
func CompareApk(a, b string) int {
	x, y := parseApk(a), parseApk(b)
	for i := 0; i < max(len(x.nums), len(y.nums)); i++ {
		if c := cmpNum(part(x.nums, i), part(y.nums, i)); c != 0 {
			return c
		}
	}
	if x.letter != y.letter {
		return cmpInt(int(x.letter), int(y.letter))
	}
	for i := 0; i < max(len(x.suffix), len(y.suffix)); i++ {
		var sx, sy apkSuf
		sx.num, sy.num = "0", "0"
		if i < len(x.suffix) {
			sx = x.suffix[i]
		}
		if i < len(y.suffix) {
			sy = y.suffix[i]
		}
		if c := cmpInt(sx.rank, sy.rank); c != 0 {
			return c
		}
		if c := cmpNum(sx.num, sy.num); c != 0 {
			return c
		}
	}
	return cmpNum(orZero(x.release), orZero(y.release))
}
