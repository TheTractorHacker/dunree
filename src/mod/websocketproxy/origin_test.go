package websocketproxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestForeignOriginNeverReachesTheBackend(t *testing.T) {
	var hits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	defer backend.Close()
	u, _ := url.Parse("ws" + strings.TrimPrefix(backend.URL, "http"))
	ask := func(origin string) int {
		r := httptest.NewRequest(http.MethodGet, "http://site.invalid/ws", nil)
		r.Header.Set("Origin", origin)
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", "websocket")
		w := httptest.NewRecorder()
		NewProxy(u, Options{}).ServeHTTP(w, r)
		return w.Code
	}
	for _, origin := range []string{"https://other.invalid", "null"} {
		if code := ask(origin); code != http.StatusForbidden || hits.Load() != 0 {
			t.Fatalf("%s: %d, backend asked %d times", origin, code, hits.Load())
		}
	}
	if code := ask("https://SITE.invalid"); code != http.StatusTeapot || hits.Load() != 1 {
		t.Fatalf("own origin: %d, %d", code, hits.Load())
	}
}
