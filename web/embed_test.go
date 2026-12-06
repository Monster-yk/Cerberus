package web

import (
	"net/http/httptest"
	"testing"
	"testing/fstest"
)

func TestSPAFallbackAndCSP(t *testing.T) {
	h := handler(fstest.MapFS{
		"index.html":      {Data: []byte("<html>app</html>")},
		"assets/app-1.js": {Data: []byte("x")},
	})
	for path, want := range map[string]int{"/": 200, "/findings/abc": 200, "/assets/app-1.js": 200, "/assets/missing.js": 404, "/v1/nope": 404} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != want {
			t.Errorf("%s: got %d want %d", path, rec.Code, want)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/repos", nil))
	if rec.Header().Get("Content-Security-Policy") == "" || rec.Body.String() != "<html>app</html>" {
		t.Fatal("route did not serve index with CSP")
	}
}

func TestUnbuiltUIIs404(t *testing.T) {
	rec := httptest.NewRecorder()
	handler(fstest.MapFS{}).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 404 {
		t.Fatalf("got %d", rec.Code)
	}
}
