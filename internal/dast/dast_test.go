package dast

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// vulnApp is a tiny deliberately vulnerable app.
func vulnApp(hits *atomic.Int64) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Server", "Apache/2.4.1")
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "x"})
		_, _ = fmt.Fprint(w, `<a href="/search?q=hi">s</a> <a href="/item?id=1">i</a> <a href="/go?next=/">g</a>
			<a href="/safe?q=1">safe</a> <a href="/logout">bye</a> <a href="https://evil.example/">x</a>
			<form action="/login" method="post"><input name="user"><input name="pass"></form>`)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, "results for %s", r.URL.Query().Get("q")) // XSS
	})
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = fmt.Fprintf(w, "results for %s", html.EscapeString(r.URL.Query().Get("q")))
	})
	mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Count(id, "'")%2 == 1 {
			w.WriteHeader(500)
			_, _ = fmt.Fprint(w, `ERROR: unterminated quoted string at or near "'"`)
			return
		}
		_, _ = fmt.Fprint(w, "item", id)
	})
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
	})
	mux.HandleFunc("/logout", func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
	})
	return mux
}

func TestScanFindsAndStaysInScope(t *testing.T) {
	var logout atomic.Int64
	srv := httptest.NewServer(vulnApp(&logout))
	defer srv.Close()
	rep, err := Run(context.Background(), Options{Target: srv.URL + "/", RPS: 1000, Active: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verified != "loopback" || rep.Pages < 4 {
		t.Fatalf("%+v", rep)
	}
	got := map[string]bool{}
	for _, f := range Findings(rep.Alerts) {
		got[f.RuleID] = true
		if f.RuleID == "dast.reflected-xss" && !strings.Contains(f.File, "/search") {
			t.Errorf("xss on wrong page: %s", f.File)
		}
	}
	for _, id := range []string{"dast.missing-csp", "dast.clickjacking", "dast.missing-nosniff", "dast.insecure-cookie", "dast.version-disclosure", "dast.reflected-xss", "dast.sql-error", "dast.open-redirect"} {
		if !got[id] {
			t.Errorf("missing %s (got %v)", id, got)
		}
	}
	if logout.Load() != 0 {
		t.Error("crawler followed /logout")
	}
}

func TestKillSwitchAndBudget(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(vulnApp(&n))
	defer srv.Close()
	rep, err := Run(context.Background(), Options{Target: srv.URL + "/", RPS: 1000, MaxRequests: 3, Active: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(rep.Stopped, ErrBudget) || rep.Requests > 4 {
		t.Errorf("budget: %+v", rep)
	}
	rep, _ = Run(context.Background(), Options{Target: srv.URL + "/", RPS: 1000}, func(c *Client) { c.Kill() })
	if !errors.Is(rep.Stopped, ErrKilled) || rep.Pages != 0 {
		t.Errorf("kill: %+v", rep)
	}
}

func TestScope(t *testing.T) {
	s := Scope{Hosts: []string{"app.example.com", "*.lab.test"}, PathPrefix: "/app"}
	for raw, want := range map[string]bool{
		"https://app.example.com/app/x":      true,
		"https://APP.example.com/app":        true,
		"https://evil.com/app":               false,
		"https://app.example.com/other":      false,
		"https://a.lab.test/app/":            true,
		"https://lab.test/app/":              false,
		"ftp://app.example.com/app":          false,
		"https://app.example.com/app/logout": false,
	} {
		u, _ := url.Parse(raw)
		if s.Allows(u) != want {
			t.Errorf("%s: want %v", raw, want)
		}
	}
}

func TestVerify(t *testing.T) {
	tok := VerificationToken([]byte("k"), "org1", "Shop.Example.com")
	if tok != VerificationToken([]byte("k"), "org1", "shop.example.com") || len(tok) != 32 {
		t.Fatal("token not stable")
	}
	target, _ := url.Parse("https://shop.example.com/")
	v := Verifier{LookupTX: func(_ context.Context, name string) ([]string, error) {
		if name == "_cerberus.shop.example.com" {
			return []string{"cerberus-verification=" + tok}, nil
		}
		return nil, errors.New("nx")
	}}
	if how, err := v.Verify(context.Background(), target, tok); err != nil || how != "dns:_cerberus.shop.example.com" {
		t.Errorf("dns: %q %v", how, err)
	}
	if _, err := v.Verify(context.Background(), target, "wrong"); !errors.Is(err, ErrNotVerified) {
		t.Errorf("wrong token accepted: %v", err)
	}
	// File proof, served by a test server reached through a custom dialer.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == WellKnownPath {
			_, _ = fmt.Fprint(w, tok)
		}
	}))
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	v = Verifier{
		LookupTX: func(context.Context, string) ([]string, error) { return nil, errors.New("nx") },
		HTTP: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}}},
	}
	target, _ = url.Parse("http://shop.example.com/")
	if how, err := v.Verify(context.Background(), target, tok); err != nil || !strings.HasPrefix(how, "file:") {
		t.Errorf("file: %q %v", how, err)
	}
	if _, err := v.Verify(context.Background(), target, ""); !errors.Is(err, ErrNotVerified) {
		t.Error("empty token accepted")
	}
}
