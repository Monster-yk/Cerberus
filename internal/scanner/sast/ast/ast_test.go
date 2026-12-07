package ast

import (
	"context"
	"strings"
	"testing"
)

func parse(t *testing.T, lang Language, src string) *File {
	t.Helper()
	f, err := Parse(context.Background(), "x", lang, []byte(src), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	return f
}

func TestDetect(t *testing.T) {
	for name, want := range map[string]Language{"a/b.js": JavaScript, "x.tsx": TSX, "m.mjs": JavaScript, "main.go": Go, "C:\\x\\y.ts": TypeScript} {
		if got, ok := Detect(name); !ok || got != want {
			t.Errorf("%s: %v %v", name, got, ok)
		}
	}
	for _, name := range []string{"a.min.js", "types.d.ts", "README.md", "x.py"} {
		if _, ok := Detect(name); ok {
			t.Errorf("%s detected", name)
		}
	}
}

func TestTreeShapeAndFields(t *testing.T) {
	f := parse(t, JavaScript, "a + b * c;")
	want := "(program (expression_statement (binary_expression left: (identifier) right: (binary_expression left: (identifier) right: (identifier)))))"
	if got := f.Root.String(); got != want {
		t.Fatalf("\n got %s\nwant %s", got, want)
	}
	bin := f.Root.Children[0].Children[0]
	if op := bin.ChildByField("operator"); op == nil || op.Text() != "+" || op.Named {
		t.Fatalf("operator %+v", op)
	}
	if bin.Start != (Point{1, 1}) || bin.ChildByField("right").Parent != bin {
		t.Fatal("positions or parents wrong")
	}
}

func TestCommentsAreDropped(t *testing.T) {
	f := parse(t, JavaScript, "// hi\nfoo(); /* x */")
	if strings.Contains(f.Root.String(), "comment") {
		t.Fatal(f.Root.String())
	}
}

func TestLimits(t *testing.T) {
	if _, err := Parse(context.Background(), "x", JavaScript, make([]byte, 100), Limits{MaxBytes: 10}); err != ErrTooLarge {
		t.Fatalf("size: %v", err)
	}
	deep := strings.Repeat("(", 3000) + "1" + strings.Repeat(")", 3000)
	if _, err := Parse(context.Background(), "x", JavaScript, []byte(deep), Limits{MaxDepth: 500}); err != ErrTooDeep {
		t.Fatalf("depth: %v", err)
	}
}

func TestSyntaxErrorsAreTolerated(t *testing.T) {
	f := parse(t, JavaScript, "eval(x);\nfunction ( {")
	if !f.HasError {
		t.Fatal("no error flagged")
	}
	found := false
	f.Root.Walk(func(n *Node) bool {
		if n.Kind == "call_expression" {
			found = true
		}
		return true
	})
	if !found {
		t.Fatal("tree-sitter should still recover the call")
	}
}

func TestQuery(t *testing.T) {
	f := parse(t, JavaScript, "eval(a);\nfoo.eval(b);\n\neval(c)")
	q, err := CompileQuery(`(call_expression function: (identifier) @fn (#eq? @fn "eval")) @call`, JavaScript)
	if err != nil {
		t.Fatal(err)
	}
	ms := q.Run(f)
	if len(ms) != 2 || ms[0]["call"].Start.Line != 1 || ms[1]["call"].Start.Line != 4 || ms[1]["fn"].Text() != "eval" {
		t.Fatalf("%d matches", len(ms))
	}
	if _, err := CompileQuery(`(nonsense_node) @x`, JavaScript); err == nil {
		t.Fatal("bad query compiled")
	}
}

func TestGo(t *testing.T) {
	f := parse(t, Go, "package main\nfunc main() { exec.Command(\"sh\", x) }")
	if !strings.Contains(f.Root.String(), "(call_expression function: (selector_expression") {
		t.Fatal(f.Root.String())
	}
}
