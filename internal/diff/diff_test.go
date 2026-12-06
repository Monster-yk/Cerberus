package diff

import (
	"reflect"
	"testing"
)

func TestParseHunkHeader(t *testing.T) {
	cases := []struct {
		in            string
		start, length int
		bad           bool
	}{
		{"@@ -1,3 +1,4 @@", 1, 4, false},
		{"@@ -10 +12 @@ func main() {", 12, 1, false},
		{"@@ -0,0 +1,25 @@", 1, 25, false},
		{"@@ -5,2 +4,0 @@", 4, 0, false},
		{"garbage", 0, 0, true},
		{"@@ -1,2 +x,3 @@", 0, 0, true},
	}
	for _, c := range cases {
		s, l, err := ParseHunkHeader(c.in)
		if (err != nil) != c.bad || s != c.start || l != c.length {
			t.Errorf("%q: got %d,%d,%v", c.in, s, l, err)
		}
	}
}

func TestAddedLines(t *testing.T) {
	patch := `@@ -1,5 +1,6 @@
 package main
-import "fmt"
+import (
+	"fmt"
+)
 func main() {
 	fmt.Println("hi")
@@ -20,3 +21,4 @@ func other() {
 	a := 1
+	b := 2
 	_ = a
\ No newline at end of file`
	got, err := AddedLines(patch)
	if err != nil {
		t.Fatal(err)
	}
	want := Lines{2: true, 3: true, 4: true, 22: true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestNewFile(t *testing.T) {
	got, _ := AddedLines("@@ -0,0 +1,3 @@\n+a\n+b\n+c")
	if len(got) != 3 || !got[1] || !got[3] {
		t.Fatalf("%v", got)
	}
}

func TestChangedRange(t *testing.T) {
	c := Changed{"a.go": Lines{10: true}}
	if !c.ContainsRange("a.go", 8, 12) || c.ContainsRange("a.go", 1, 9) || c.Contains("b.go", 10) {
		t.Fatal("range logic wrong")
	}
}

func FuzzAddedLines(f *testing.F) {
	f.Add("@@ -1,2 +1,3 @@\n a\n+b\n c")
	f.Add("@@ garbage")
	f.Fuzz(func(_ *testing.T, s string) { _, _ = AddedLines(s) })
}
