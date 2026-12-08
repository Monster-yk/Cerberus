package version

import "testing"

func TestDpkg(t *testing.T) {
	less := [][2]string{
		{"1.0", "1.1"}, {"1.0~rc1", "1.0"}, {"1.0", "1.0+deb12u1"}, {"1.2.3-1", "1.2.3-2"},
		{"1.9", "1.10"}, {"2.36-9", "2.36-9+deb12u4"}, {"9.9", "1:0.1"}, {"1.0~~", "1.0~"},
		{"3.0.11-1~deb12u1", "3.0.11-1~deb12u2"}, {"1.0a", "1.0b"}, {"1.0-1", "1.0.1-1"},
	}
	for _, c := range less {
		if CompareDpkg(c[0], c[1]) >= 0 || CompareDpkg(c[1], c[0]) <= 0 {
			t.Errorf("want %s < %s", c[0], c[1])
		}
	}
	if CompareDpkg("0:1.0-1", "1.0-1") != 0 {
		t.Error("epoch 0 equals none")
	}
	if !Less("Debian", "1.0~rc1", "1.0") {
		t.Error("dispatch")
	}
}

func TestApk(t *testing.T) {
	less := [][2]string{
		{"1.2.3-r0", "1.2.3-r1"}, {"1.2.3_rc1-r0", "1.2.3-r0"}, {"1.2.3-r9", "1.2.3_p1-r0"},
		{"1.2-r0", "1.10-r0"}, {"3.0.8-r0", "3.0.10-r0"}, {"1.2a-r0", "1.2b-r0"},
		{"1.2_alpha-r0", "1.2_beta-r0"}, {"2.36.1-r2", "2.36.1-r10"},
	}
	for _, c := range less {
		if CompareApk(c[0], c[1]) >= 0 || CompareApk(c[1], c[0]) <= 0 {
			t.Errorf("want %s < %s", c[0], c[1])
		}
	}
	if !Less("Alpine", "3.0.8-r0", "3.0.10-r0") {
		t.Error("dispatch")
	}
}

func FuzzDpkg(f *testing.F) {
	f.Add("1:2.3~rc1-4", "2.3")
	f.Fuzz(func(t *testing.T, a, b string) {
		if CompareDpkg(a, b) != -CompareDpkg(b, a) {
			t.Fatalf("asymmetric %q %q", a, b)
		}
	})
}
