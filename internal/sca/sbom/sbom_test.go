package sbom

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Monster-yk/cerberus/internal/sca/deps"
)

func sample() *deps.Graph {
	return deps.NewGraph([]deps.Package{
		{Ecosystem: deps.NPM, Name: "express", Version: "4.17.1", Direct: true, License: "MIT"},
		{Ecosystem: deps.NPM, Name: "qs", Version: "6.7.0", Parents: []string{"npm:express@4.17.1"}, License: "(MIT OR Apache-2.0)"},
		{Ecosystem: deps.NPM, Name: "@types/node", Version: "20.0.0", Direct: true, Dev: true},
	})
}

// TestCycloneDXShape checks the fields the CycloneDX 1.5 JSON schema requires
// and that every dependency ref points at a component.
func TestCycloneDXShape(t *testing.T) {
	b := Build(sample(), []VulnRef{{ID: "GHSA-hrpp-h998-j3pp", PURL: "pkg:npm/qs@6.7.0", Severity: "high", Score: 7.5, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}},
		Options{Name: "acme/api", Version: "abc123", Tool: "cerberus", ToolVersion: "dev"})
	var buf bytes.Buffer
	if err := Write(&buf, b); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["bomFormat"] != "CycloneDX" || doc["specVersion"] != "1.5" || !strings.HasPrefix(doc["serialNumber"].(string), "urn:uuid:") {
		t.Fatal("header")
	}
	refs := map[string]bool{b.Metadata.Component.BOMRef: true}
	for _, c := range b.Components {
		if c.Type == "" || c.Name == "" || c.BOMRef == "" {
			t.Fatalf("component %+v", c)
		}
		refs[c.BOMRef] = true
	}
	for _, d := range b.Dependencies {
		if !refs[d.Ref] {
			t.Fatalf("dangling ref %s", d.Ref)
		}
		for _, x := range d.DependsOn {
			if !refs[x] {
				t.Fatalf("dangling dependsOn %s", x)
			}
		}
	}
	if b.Dependencies[0].Ref != "app:acme/api" || len(b.Dependencies[0].DependsOn) != 2 {
		t.Fatalf("root deps %+v", b.Dependencies[0])
	}
	var scoped *Component
	for i := range b.Components {
		if b.Components[i].Name == "node" {
			scoped = &b.Components[i]
		}
	}
	if scoped == nil || scoped.Group != "@types" || scoped.Scope != "optional" {
		t.Fatalf("scoped dev package: %+v", scoped)
	}
	if len(b.Vulnerabilities) != 1 || b.Vulnerabilities[0].Ratings[0].Method != "CVSSv31" {
		t.Fatal("vulnerabilities")
	}
	if !strings.Contains(buf.String(), `"expression": "(MIT OR Apache-2.0)"`) {
		t.Fatal("licence expression")
	}
}

func TestDiff(t *testing.T) {
	base := []deps.Package{
		{Ecosystem: deps.NPM, Name: "express", Version: "4.17.1", Direct: true},
		{Ecosystem: deps.NPM, Name: "qs", Version: "6.7.0"},
		{Ecosystem: deps.NPM, Name: "left-pad", Version: "1.0.0", Direct: true},
	}
	head := []deps.Package{
		{Ecosystem: deps.NPM, Name: "express", Version: "4.18.2", Direct: true},
		{Ecosystem: deps.NPM, Name: "qs", Version: "6.7.0"},
		{Ecosystem: deps.NPM, Name: "axios", Version: "1.6.0", Direct: true},
	}
	var got []string
	for _, c := range Diff(base, head) {
		got = append(got, c.Name+":"+c.Kind(c.Ecosystem))
	}
	if strings.Join(got, ",") != "axios:added,express:upgraded,left-pad:removed" {
		t.Fatalf("diff = %v", got)
	}
}
