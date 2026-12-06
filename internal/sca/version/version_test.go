package version

import "testing"

func TestCompare(t *testing.T) {
	cases := []struct {
		eco, a, b string
		want      int
	}{
		{"npm", "1.10.0", "1.9.0", 1},
		{"npm", "1.0.0-rc.1", "1.0.0", -1},
		{"npm", "1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"npm", "1.0.0-alpha.1", "1.0.0-alpha.beta", -1},
		{"npm", "1.0.0-beta.2", "1.0.0-beta.11", -1},
		{"npm", "1.0.0-rc.1", "1.0.0-beta.11", 1},
		{"npm", "1.0.0+build.5", "1.0.0", 0},
		{"Go", "v2.0.0+incompatible", "v2.0.0", 0},
		{"Go", "v1.2", "v1.2.0", 0},
		{"Go", "v0.0.0-20190308221718-c2843e01d9a2", "v0.0.1", -1},
		{"Go", "v0.0.0-20190308221718-c2843e01d9a2", "v0.0.0-20200101000000-aaaaaaaaaaaa", -1},
		{"Go", "v1.20.0", "v1.3.0", 1},
		{"crates.io", "0.9.99", "0.10.0", -1},
		{"PyPI", "1.0", "1.0.0", 0},
		{"PyPI", "1.0.dev1", "1.0a1", -1},
		{"PyPI", "1.0a1", "1.0b1", -1},
		{"PyPI", "1.0b2", "1.0rc1", -1},
		{"PyPI", "1.0rc1", "1.0", -1},
		{"PyPI", "1.0", "1.0.post1", -1},
		{"PyPI", "1.0.post1", "1.1.dev0", -1},
		{"PyPI", "1!0.1", "2.0", 1},
		{"PyPI", "2.0.0", "10.0", -1},
		{"PyPI", "1.0-alpha-1", "1.0a1", 0},
		{"PyPI", "1.0+local.7", "1.0", 1},
		{"Maven", "1.0", "1.0.0", 0},
		{"Maven", "1.0-alpha-1", "1.0", -1},
		{"Maven", "1.0-SNAPSHOT", "1.0", -1},
		{"Maven", "1.0-rc1", "1.0-SNAPSHOT", -1},
		{"Maven", "1.0-sp1", "1.0", 1},
		{"Maven", "2.14.1", "2.15.0", -1},
		{"Maven", "2.17.0", "2.3.1", 1},
		{"Maven", "1.0.Final", "1.0", 0},
		{"Maven", "1.0.1", "1.0-sp", 1},
	}
	for _, c := range cases {
		if got := Compare(c.eco, c.a, c.b); got != c.want {
			t.Errorf("%s: Compare(%q, %q) = %d, want %d", c.eco, c.a, c.b, got, c.want)
		}
		if got := Compare(c.eco, c.b, c.a); got != -c.want {
			t.Errorf("%s: Compare(%q, %q) = %d, want %d (antisymmetry)", c.eco, c.b, c.a, got, -c.want)
		}
	}
}

func FuzzCompareAntisymmetric(f *testing.F) {
	f.Add("1.0.0", "1.0.0-rc.1", "npm")
	f.Add("1!2.0.post1", "2.0.dev3", "PyPI")
	f.Add("1.0-SNAPSHOT", "1.0-sp-1", "Maven")
	f.Fuzz(func(t *testing.T, a, b, eco string) {
		if Compare(eco, a, b) != -Compare(eco, b, a) {
			t.Fatalf("not antisymmetric: %q %q %q", eco, a, b)
		}
	})
}
