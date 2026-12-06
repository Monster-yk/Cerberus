package repos_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/google/uuid"

	"github.com/Monster-yk/cerberus/internal/apperr"
	"github.com/Monster-yk/cerberus/internal/repos"
	"github.com/Monster-yk/cerberus/internal/store/memstore"
)

func TestCreateNormalises(t *testing.T) {
	svc := repos.NewService(memstore.New())
	r, err := svc.Create(context.Background(), uuid.New(), repos.CreateInput{URL: "  https://github.com/acme/api.git "})
	if err != nil {
		t.Fatal(err)
	}
	if r.FullName != "acme/api" || r.DefaultBranch != "main" || r.URL != "https://github.com/acme/api.git" {
		t.Fatalf("not normalised: %+v", r)
	}
}

func TestCreateRejectsBadURLs(t *testing.T) {
	svc := repos.NewService(memstore.New())
	for _, u := range []string{"", "github.com/acme/api", "ftp://x/y", "javascript:alert(1)", "https://user:pass@github.com/acme/api", "https:///nohost"} {
		_, err := svc.Create(context.Background(), uuid.New(), repos.CreateInput{FullName: "x", URL: u})
		var inv *apperr.InvalidError
		if !errors.As(err, &inv) || inv.Field != "url" {
			t.Errorf("url %q: want invalid url, got %v", u, err)
		}
	}
}

func TestCreateDuplicateIsConflict(t *testing.T) {
	svc := repos.NewService(memstore.New())
	org := uuid.New()
	in := repos.CreateInput{URL: "https://github.com/acme/api"}
	if _, err := svc.Create(context.Background(), org, in); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Create(context.Background(), org, in); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("want conflict, got %v", err)
	}
	// Same name in another org is fine.
	if _, err := svc.Create(context.Background(), uuid.New(), in); err != nil {
		t.Fatalf("other org: %v", err)
	}
}

func TestListPagination(t *testing.T) {
	svc := repos.NewService(memstore.New())
	org := uuid.New()
	ctx := context.Background()
	for i := 0; i < 1000; i++ {
		if _, err := svc.Create(ctx, org, repos.CreateInput{URL: fmt.Sprintf("https://github.com/acme/r%04d", i)}); err != nil {
			t.Fatal(err)
		}
	}

	seen := map[uuid.UUID]bool{}
	var prev *repos.Repository
	cursor, pages := "", 0
	for {
		p, err := svc.List(ctx, org, cursor, 200)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		for i := range p.Items {
			r := p.Items[i]
			if seen[r.ID] {
				t.Fatalf("duplicate %s", r.FullName)
			}
			if prev != nil && r.CreatedAt.After(prev.CreatedAt) {
				t.Fatalf("not newest-first")
			}
			seen[r.ID], prev = true, &r
		}
		if p.NextCursor == "" {
			break
		}
		cursor = p.NextCursor
	}
	if len(seen) != 1000 || pages != 5 {
		t.Fatalf("saw %d items over %d pages", len(seen), pages)
	}
}

func TestListBadCursor(t *testing.T) {
	svc := repos.NewService(memstore.New())
	_, err := svc.List(context.Background(), uuid.New(), "garbage!", 10)
	var inv *apperr.InvalidError
	if !errors.As(err, &inv) || inv.Field != "cursor" {
		t.Fatalf("want invalid cursor, got %v", err)
	}
}
