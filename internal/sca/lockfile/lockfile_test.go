package lockfile

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Monster-yk/cerberus/internal/sca/deps"
)

func parse(t *testing.T, dir, base string) map[string]deps.Package {
	t.Helper()
	abs, _ := filepath.Abs(filepath.Join("testdata", dir, base))
	data, err := os.ReadFile(abs)
	if err != nil {
		t.Fatal(err)
	}
	p := For(base)
	if p == nil {
		t.Fatalf("no parser for %s", base)
	}
	pkgs, err := p.Parse(File{Path: base, Data: data, Abs: abs})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]deps.Package{}
	for _, pk := range pkgs {
		out[pk.Name+"@"+pk.Version] = pk
	}
	return out
}

func names(m map[string]deps.Package) string {
	var s []string
	for k := range m {
		s = append(s, k)
	}
	sort.Strings(s)
	return strings.Join(s, " ")
}

func want(t *testing.T, m map[string]deps.Package, all string) {
	t.Helper()
	if got := names(m); got != all {
		t.Fatalf("packages:\n got %s\nwant %s", got, all)
	}
}

func TestGoMod(t *testing.T) {
	m := parse(t, "gomod", "go.mod")
	want(t, m, "github.com/gin-gonic/gin@v1.9.0 github.com/go-playground/validator/v10@v10.11.2 golang.org/x/net@v0.7.0 stdlib@v1.21.0")
	if !m["github.com/gin-gonic/gin@v1.9.0"].Direct || m["golang.org/x/net@v0.7.0"].Direct {
		t.Fatal("direct flags")
	}
}

func TestPackageLockV3(t *testing.T) {
	m := parse(t, "npm2", "package-lock.json")
	want(t, m, "@scope/pkg@1.0.0 body-parser@1.19.0 debug@2.6.9 express@4.17.1 jest@29.7.0 lodash@4.17.20 ms@2.0.0 ms@2.1.3 qs@6.7.0")
	if !m["express@4.17.1"].Direct || !m["jest@29.7.0"].Direct || !m["jest@29.7.0"].Dev || m["qs@6.7.0"].Direct {
		t.Fatal("direct/dev flags")
	}
	if p := m["qs@6.7.0"].Parents; len(p) != 2 {
		t.Fatalf("qs parents = %v", p)
	}
	// debug's nested ms@2.0.0, while jest resolves the hoisted ms@2.1.3.
	if p := m["ms@2.0.0"].Parents; len(p) != 1 || p[0] != "npm:debug@2.6.9" {
		t.Fatalf("ms@2.0.0 parents = %v", p)
	}
	if p := m["ms@2.1.3"].Parents; len(p) != 1 || p[0] != "npm:jest@29.7.0" {
		t.Fatalf("ms@2.1.3 parents = %v", p)
	}
	if m["@scope/pkg@1.0.0"].License != "GPL-3.0" || m["qs@6.7.0"].License != "BSD-3-Clause" {
		t.Fatal("licenses")
	}
	g := deps.NewGraph(mapValues(m))
	if via := strings.Join(g.IntroducedVia("npm:ms@2.0.0"), " → "); via != "express → body-parser → debug → ms" {
		t.Fatalf("via %s", via)
	}
}

func mapValues(m map[string]deps.Package) []deps.Package {
	var out []deps.Package
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func TestPackageLockV1(t *testing.T) {
	m := parse(t, "npm1", "package-lock.json")
	want(t, m, "express@4.16.0 minimist@1.2.0 nested@0.1.0 qs@6.5.1")
	if !m["express@4.16.0"].Direct || m["nested@0.1.0"].Direct || !m["minimist@1.2.0"].Dev {
		t.Fatal("flags")
	}
	if p := m["qs@6.5.1"].Parents; len(p) != 1 || p[0] != "npm:express@4.16.0" {
		t.Fatalf("requires edge: %v", p)
	}
}

func TestPNPM6(t *testing.T) {
	m := parse(t, "pnpm6", "pnpm-lock.yaml")
	want(t, m, "@babel/core@7.22.0 express@4.17.1 qs@6.7.0 typescript@5.0.4")
	if !m["express@4.17.1"].Direct || !m["typescript@5.0.4"].Dev || m["qs@6.7.0"].Direct || len(m["qs@6.7.0"].Parents) != 1 {
		t.Fatalf("%+v", m)
	}
}

func TestPNPM9(t *testing.T) {
	m := parse(t, "pnpm9", "pnpm-lock.yaml")
	want(t, m, "loose-envify@1.4.0 react-dom@18.2.0 react@18.2.0")
	if !m["react-dom@18.2.0"].Direct || len(m["loose-envify@1.4.0"].Parents) != 2 {
		t.Fatalf("%+v", m)
	}
}

func TestYarnClassic(t *testing.T) {
	m := parse(t, "yarn1", "yarn.lock")
	want(t, m, "@babel/code-frame@7.12.13 @babel/highlight@7.13.10 lodash@4.17.20")
	if !m["lodash@4.17.20"].Direct || m["@babel/highlight@7.13.10"].Direct || len(m["@babel/highlight@7.13.10"].Parents) != 1 {
		t.Fatalf("%+v", m)
	}
}

func TestYarnBerry(t *testing.T) {
	m := parse(t, "berry", "yarn.lock")
	want(t, m, "minimist@1.2.5")
}

func TestRequirements(t *testing.T) {
	m := parse(t, "pip", "requirements.txt")
	want(t, m, "django@3.2.0 flask-cors@3.0.9 pyyaml@5.3.1 requests@2.25.1 urllib3@1.26.4")
}

func TestPoetry(t *testing.T) {
	m := parse(t, "poetry", "poetry.lock")
	want(t, m, "certifi@2020.12.5 pytest@6.2.2 requests@2.25.1 urllib3@1.26.4")
	if !m["requests@2.25.1"].Direct || m["urllib3@1.26.4"].Direct || !m["pytest@6.2.2"].Dev || !m["pytest@6.2.2"].Direct {
		t.Fatalf("%+v", m)
	}
}

func TestPom(t *testing.T) {
	m := parse(t, "maven", "pom.xml")
	want(t, m, "com.acme:common@1.4.0 com.fasterxml.jackson.core:jackson-databind@2.12.1 com.google.guava:guava@29.0-jre junit:junit@4.12 org.apache.logging.log4j:log4j-core@2.14.1")
	if !m["junit:junit@4.12"].Dev {
		t.Fatal("test scope")
	}
}

func TestCargo(t *testing.T) {
	m := parse(t, "cargo", "Cargo.lock")
	want(t, m, "libc@0.2.139 serde@1.0.150 time@0.1.45")
	if !m["serde@1.0.150"].Direct || m["libc@0.2.139"].Direct || len(m["libc@0.2.139"].Parents) != 1 {
		t.Fatalf("%+v", m)
	}
}

func TestNormalizePyPI(t *testing.T) {
	for in, out := range map[string]string{"Flask_Cors": "flask-cors", "zope.interface": "zope-interface", "a__-b": "a-b", "Django": "django"} {
		if got := NormalizePyPI(in); got != out {
			t.Errorf("%s -> %s", in, got)
		}
	}
}

func TestFindAll(t *testing.T) {
	res, err := FindAll(context.Background(), "testdata")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 11 || len(res.Errors) != 0 {
		t.Fatalf("files=%v errors=%v", res.Files, res.Errors)
	}
	for _, p := range res.Packages {
		if p.PURL == "" || p.Source == "" {
			t.Fatalf("unfilled %+v", p)
		}
	}
}

func FuzzParsers(f *testing.F) {
	f.Add("yarn.lock", "a@^1:\n  version \"1.0.0\"\n")
	f.Add("requirements.txt", "x==1\n")
	f.Add("package-lock.json", `{"packages":{"node_modules/a":{"version":"1"}}}`)
	f.Add("pnpm-lock.yaml", "packages:\n  /a@1.0.0: {}\n")
	f.Fuzz(func(_ *testing.T, base, data string) {
		if p := For(base); p != nil {
			_, _ = p.Parse(File{Path: base, Data: []byte(data)})
		}
	})
}
