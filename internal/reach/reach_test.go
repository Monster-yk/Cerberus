package reach

import (
	"context"
	"testing"
)

func build(t *testing.T, dir string) *Index {
	t.Helper()
	ix, err := Build(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return ix
}

func TestGo(t *testing.T) {
	ix := build(t, "testdata/goapp")
	cases := []struct {
		t    Target
		want Level
	}{
		{Target{Ecosystem: "Go", Package: "golang.org/x/net", Imports: []Import{{Path: "golang.org/x/net/html", Symbols: []string{"Parse"}}}}, Called},
		{Target{Ecosystem: "Go", Package: "golang.org/x/net", Imports: []Import{{Path: "golang.org/x/net/html", Symbols: []string{"Render"}}}}, Imported},
		{Target{Ecosystem: "Go", Package: "golang.org/x/net", Imports: []Import{{Path: "golang.org/x/net/http2"}}}, NotImported},
		{Target{Ecosystem: "Go", Package: "gopkg.in/yaml.v3"}, Called},
		{Target{Ecosystem: "Go", Package: "github.com/lib/pq"}, Imported},
		{Target{Ecosystem: "Go", Package: "github.com/unused/thing"}, Referenced},
		{Target{Ecosystem: "Go", Package: "github.com/only/intests"}, NotImported},
		{Target{Ecosystem: "npm", Package: "lodash"}, Unknown},
	}
	for _, c := range cases {
		got := ix.Analyze(c.t)
		if got.Level != c.want {
			t.Errorf("%s %v: got %q want %q (%+v)", c.t.Package, c.t.Imports, got.Level, c.want, got.Evidence)
		}
		if got.Level == Called && (len(got.Evidence) == 0 || got.Evidence[0].Line == 0) {
			t.Errorf("no evidence for %s", c.t.Package)
		}
	}
}

func TestJS(t *testing.T) {
	ix := build(t, "testdata/jsapp")
	cases := []struct {
		pkg  string
		syms []string
		want Level
	}{
		{"lodash", []string{"template"}, Called},
		{"lodash", []string{"merge"}, Imported},
		{"lodash", nil, Called},
		{"qs", nil, Called},
		{"qs", []string{"parse"}, Called},
		{"axios", nil, Referenced},
		{"deep-merge", nil, Imported},
		{"side-effect", nil, Imported},
		{"minimist", nil, Imported}, // only called from a test
		{"express", nil, NotImported},
	}
	for _, c := range cases {
		tg := Target{Ecosystem: "npm", Package: c.pkg}
		if c.syms != nil {
			tg.Imports = []Import{{Symbols: c.syms}}
		}
		if got := ix.Analyze(tg); got.Level != c.want {
			t.Errorf("%s %v: got %q want %q (%+v)", c.pkg, c.syms, got.Level, c.want, got.Evidence)
		}
	}
}

func TestBindings(t *testing.T) {
	bs := parseBindings("React, { useState as uS, type FC }")
	if len(bs) != 3 || bs[0].local != "uS" || bs[0].symbol != "useState" || bs[2].local != "React" {
		t.Errorf("%+v", bs)
	}
}
