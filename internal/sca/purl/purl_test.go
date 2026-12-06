package purl

import "testing"

func TestRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		eco, name, ver, want string
	}{
		{"npm", "lodash", "4.17.20", "pkg:npm/lodash@4.17.20"},
		{"npm", "@babel/core", "7.0.0", "pkg:npm/%40babel/core@7.0.0"},
		{"Go", "github.com/gin-gonic/gin", "v1.9.0", "pkg:golang/github.com/gin-gonic/gin@v1.9.0"},
		{"PyPI", "requests", "2.31.0", "pkg:pypi/requests@2.31.0"},
		{"Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
		{"crates.io", "serde", "1.0.0", "pkg:cargo/serde@1.0.0"},
	} {
		p := For(tc.eco, tc.name, tc.ver)
		if got := p.String(); got != tc.want {
			t.Errorf("For(%s,%s) = %s want %s", tc.eco, tc.name, got, tc.want)
		}
		back, err := Parse(tc.want)
		if err != nil {
			t.Fatalf("Parse(%s): %v", tc.want, err)
		}
		if back.String() != tc.want {
			t.Errorf("round trip %s -> %s", tc.want, back.String())
		}
	}
}

func TestParseFull(t *testing.T) {
	p, err := Parse("pkg:maven/org.x/y@1.0?type=jar&classifier=sources#sub/path")
	if err != nil || p.Namespace != "org.x" || p.Name != "y" || p.Version != "1.0" || p.Qualifiers["classifier"] != "sources" || p.Subpath != "sub/path" {
		t.Fatalf("%+v %v", p, err)
	}
	for _, bad := range []string{"npm/x", "pkg:npm", "pkg:/x", "pkg:npm/"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) should fail", bad)
		}
	}
}
