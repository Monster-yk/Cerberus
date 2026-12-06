package deps

import (
	"strings"
	"testing"
)

func TestGraphAndIntroducedVia(t *testing.T) {
	k := func(n, v string) string { return Key(NPM, n, v) }
	g := NewGraph([]Package{
		{Ecosystem: NPM, Name: "express", Version: "4.17.1", Direct: true},
		{Ecosystem: NPM, Name: "body-parser", Version: "1.19.0", Parents: []string{k("express", "4.17.1")}},
		{Ecosystem: NPM, Name: "qs", Version: "6.7.0", Parents: []string{k("express", "4.17.1"), k("body-parser", "1.19.0")}},
		{Ecosystem: NPM, Name: "debug", Version: "2.6.9", Parents: []string{k("body-parser", "1.19.0")}},
		{Ecosystem: NPM, Name: "lodash", Version: "4.17.20", Direct: true},
		{Ecosystem: NPM, Name: "lodash", Version: "4.17.20"}, // duplicate entry merges
	})
	if len(g.Pkgs) != 5 {
		t.Fatalf("pkgs = %d", len(g.Pkgs))
	}
	if via := strings.Join(g.IntroducedVia(k("qs", "6.7.0")), " → "); via != "express → qs" {
		t.Fatalf("via = %s", via)
	}
	if via := strings.Join(g.IntroducedVia(k("debug", "2.6.9")), " → "); via != "express → body-parser → debug" {
		t.Fatalf("via = %s", via)
	}
	if via := g.IntroducedVia(k("lodash", "4.17.20")); len(via) != 1 {
		t.Fatalf("direct via = %v", via)
	}
	if d := g.Descendants(k("express", "4.17.1")); len(d) != 3 {
		t.Fatalf("descendants = %v", d)
	}
	if g.Pkgs[k("lodash", "4.17.20")].PURL != "pkg:npm/lodash@4.17.20" {
		t.Fatal("purl not filled")
	}
}
