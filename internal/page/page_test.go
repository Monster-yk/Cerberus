package page

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestRoundTrip(t *testing.T) {
	c := Cursor{CreatedAt: time.Date(2026, 12, 6, 10, 0, 0, 123456789, time.UTC), ID: uuid.New()}
	got, err := Decode(Encode(c))
	if err != nil {
		t.Fatal(err)
	}
	if !got.CreatedAt.Equal(c.CreatedAt) || got.ID != c.ID {
		t.Fatalf("got %+v want %+v", got, c)
	}
}

func TestDecodeEmptyIsFirstPage(t *testing.T) {
	c, err := Decode("")
	if err != nil || c != nil {
		t.Fatalf("got %v, %v", c, err)
	}
}

func TestDecodeRejectsGarbage(t *testing.T) {
	for _, s := range []string{"!!!", "bm9waXBl", "MTIzfG5vdC1hLXV1aWQ", "YWJjfDAwMDAwMDAwLTAwMDAtMDAwMC0wMDAwLTAwMDAwMDAwMDAwMA"} {
		if _, err := Decode(s); err == nil {
			t.Errorf("Decode(%q) should fail", s)
		}
	}
}

func TestClampLimit(t *testing.T) {
	cases := map[int]int{-1: DefaultLimit, 0: DefaultLimit, 10: 10, MaxLimit + 1: MaxLimit}
	for in, want := range cases {
		if got := ClampLimit(in); got != want {
			t.Errorf("ClampLimit(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestBuild(t *testing.T) {
	base := time.Now()
	rows := make([]Cursor, 3)
	for i := range rows {
		rows[i] = Cursor{CreatedAt: base.Add(-time.Duration(i) * time.Second), ID: uuid.New()}
	}
	id := func(c Cursor) Cursor { return c }

	p := Build(rows, 2, id)
	if len(p.Items) != 2 || p.NextCursor == "" {
		t.Fatalf("want 2 items and a cursor, got %d %q", len(p.Items), p.NextCursor)
	}
	next, _ := Decode(p.NextCursor)
	if next.ID != rows[1].ID {
		t.Errorf("cursor should point at last returned item")
	}

	p = Build(rows, 3, id)
	if len(p.Items) != 3 || p.NextCursor != "" {
		t.Fatalf("last page should have no cursor, got %q", p.NextCursor)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(Encode(Cursor{CreatedAt: time.Now(), ID: uuid.New()}))
	f.Add("")
	f.Add("%%%")
	f.Fuzz(func(_ *testing.T, s string) {
		_, _ = Decode(s) // must never panic
	})
}
