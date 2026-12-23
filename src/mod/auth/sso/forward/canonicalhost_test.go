package forward

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuthServerGetsTheCanonicalHostName(t *testing.T) {
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = []string{r.Header.Get(HeaderXForwardedHost), r.Host}
	}))
	defer server.Close()
	ar := &AuthRouter{client: server.Client(), options: &AuthRouterOptions{Address: server.URL, PreserveHost: true}}

	for sent, want := range map[string]string{
		"b.example":      "b.example",
		"B.Example":      "b.example",
		"b.example.":     "b.example",
		"b.example:80":   "b.example",
		"b.example:1":    "b.example",
		"b.example:8080": "b.example:8080",
	} {
		r := httptest.NewRequest(http.MethodGet, "http://b.example/", nil)
		r.Host = sent
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080}))
		if err := ar.HandleAuthProviderRouting(httptest.NewRecorder(), r); err != nil {
			t.Fatalf("%s: %v", sent, err)
		}
		if len(seen) != 2 || seen[0] != want || seen[1] != want {
			t.Errorf("Host %q: the auth server saw %v, want %q", sent, seen, want)
		}
		if r.Host != sent {
			t.Errorf("the request's own Host was changed to %q", r.Host)
		}
	}
}
