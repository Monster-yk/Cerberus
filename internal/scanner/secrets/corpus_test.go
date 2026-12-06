package secrets

import (
	"bufio"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

type sample struct{ label, line string }

var placeholderRe = regexp.MustCompile(`\{\{([a-z0-9-]+)\}\}`)

// corpus is the labelled file plus generated positives for every rule.
func corpus(t testing.TB) []sample {
	t.Helper()
	f, err := os.Open("testdata/corpus.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	g := newGen(42)
	var out []sample
	s := bufio.NewScanner(f)
	for s.Scan() {
		l := s.Text()
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		label, line, ok := strings.Cut(l, "\t")
		if !ok {
			t.Fatalf("bad corpus line %q", l)
		}
		line = placeholderRe.ReplaceAllStringFunc(line, func(m string) string { return g.fake(m[2 : len(m)-2]) })
		out = append(out, sample{label, line})
	}
	for _, r := range sc.Rules() {
		for range 4 {
			out = append(out, sample{r.ID, g.line(r.ID)})
		}
	}
	return out
}

// TestPrecisionRecall prints TP/FP/FN and enforces precision >= 95% and
// recall >= 95% on the labelled corpus.
func TestPrecisionRecall(t *testing.T) {
	samples := corpus(t)
	if len(samples) < 100 {
		t.Fatalf("corpus has %d samples, want 100+", len(samples))
	}
	var tp, fp, fn int
	for _, s := range samples {
		got := sc.ScanLine([]byte(s.line))
		switch {
		case s.label == "none":
			fp += len(got)
			if len(got) > 0 {
				t.Logf("FP %v on %q", got, s.line)
			}
		case slices.Contains(got, s.label):
			tp++
			fp += len(got) - 1 // any other rule firing too is a false positive
		default:
			fn++
			t.Logf("FN %s on %q (got %v)", s.label, Redact(s.line), got)
		}
	}
	precision := float64(tp) / float64(max(tp+fp, 1))
	recall := float64(tp) / float64(max(tp+fn, 1))
	t.Logf("samples=%d TP=%d FP=%d FN=%d precision=%.3f recall=%.3f", len(samples), tp, fp, fn, precision, recall)
	if precision < 0.95 || recall < 0.95 {
		t.Fatalf("precision %.3f / recall %.3f below 0.95", precision, recall)
	}
}

func FuzzScanLine(f *testing.F) {
	for _, s := range corpus(f) {
		f.Add([]byte(s.line))
	}
	f.Add([]byte{0xff, 0xfe, 0x00})
	f.Fuzz(func(t *testing.T, line []byte) {
		for _, id := range sc.ScanLine(line) {
			if id == "" {
				t.Fatal("empty rule id")
			}
		}
	})
}
