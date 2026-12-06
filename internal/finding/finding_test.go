package finding

import "testing"

func base() Finding {
	return Finding{Scanner: "secrets", RuleID: "aws-key", File: "cfg/app.yml", StartLine: 10, Snippet: `key: "AKIA****"`}
}

func TestFingerprintIgnoresLineAndWhitespace(t *testing.T) {
	a := base()
	b := base()
	b.StartLine, b.EndLine = 42, 42
	b.Snippet = "  key:   \"AKIA****\"\t"
	if Fingerprint(a, 0) != Fingerprint(b, 0) {
		t.Fatal("moving or reformatting should keep the fingerprint")
	}
}

func TestFingerprintChangesWithIdentity(t *testing.T) {
	a := base()
	for _, mutate := range []func(*Finding){
		func(f *Finding) { f.RuleID = "gh-token" },
		func(f *Finding) { f.File = "other.yml" },
		func(f *Finding) { f.Scanner = "sast" },
		func(f *Finding) { f.Snippet = "different" },
	} {
		b := base()
		mutate(&b)
		if Fingerprint(a, 0) == Fingerprint(b, 0) {
			t.Fatalf("collision for %+v", b)
		}
	}
}

func TestAssignFingerprintsSeparatesDuplicates(t *testing.T) {
	fs := []Finding{base(), base(), base()}
	fs[1].StartLine, fs[2].StartLine = 20, 30
	AssignFingerprints(fs)
	if fs[0].Fingerprint == fs[1].Fingerprint || fs[1].Fingerprint == fs[2].Fingerprint {
		t.Fatal("identical snippets need distinct fingerprints")
	}
	again := []Finding{base(), base(), base()}
	AssignFingerprints(again)
	for i := range fs {
		if fs[i].Fingerprint != again[i].Fingerprint {
			t.Fatal("fingerprints must be deterministic")
		}
	}
}

func TestAtLeast(t *testing.T) {
	cases := []struct {
		sev, threshold string
		want           bool
	}{
		{Critical, High, true}, {High, High, true}, {Medium, High, false},
		{Info, Info, true}, {Critical, "never", false}, {"bogus", Low, false},
	}
	for _, c := range cases {
		if got := AtLeast(c.sev, c.threshold); got != c.want {
			t.Errorf("AtLeast(%s,%s)=%v", c.sev, c.threshold, got)
		}
	}
}

func TestNormalise(t *testing.T) {
	f := Normalise(Finding{Severity: "SEVERE", StartLine: -3, File: `\src\a.go`, Title: string(make([]byte, 500))})
	if f.Severity != Info || f.StartLine != 0 || f.File != "src/a.go" || len(f.Title) > 310 {
		t.Fatalf("%+v", f)
	}
}
