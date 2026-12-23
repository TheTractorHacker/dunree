package cluster

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPublicHealthAnswerNamesOnlyTheStatus(t *testing.T) {
	h := NewHealthEndpoint("9.9.9")
	ask := func(addr, forwarded string) string {
		r := httptest.NewRequest("GET", HealthPath, nil)
		r.RemoteAddr = addr
		if forwarded != "" {
			r.Header.Set("X-Forwarded-For", forwarded)
		}
		w := httptest.NewRecorder()
		h.Serve(w, r, true, 4)
		return w.Body.String()
	}
	for _, got := range []string{ask("203.0.113.9:1", ""), ask("10.0.0.2:1", "203.0.113.9")} {
		if got != `{"status":"ok"}` {
			t.Errorf("public: %s", got)
		}
	}
	for _, got := range []string{ask("127.0.0.1:1", ""), ask("192.168.1.5:1", "")} {
		if !strings.Contains(got, "9.9.9") {
			t.Errorf("local: %s", got)
		}
	}
	h.Configure([]string{"203.0.113.9"}, false)
	if got := ask("203.0.113.9:1", ""); !strings.Contains(got, "9.9.9") {
		t.Errorf("allow listed: %s", got)
	}
}

// A proxy on this machine passing on a visitor arrives from loopback; the floating IP details are not for it
func TestForwardedRequestGetsNoFloatingIPDetails(t *testing.T) {
	h := NewHealthEndpoint("9.9.9")
	h.SetExtra(func(r *http.Request) map[string]any { return map[string]any{"iface": "eth0"} })
	ask := func(forwarded string) string {
		r := httptest.NewRequest("GET", HealthPath, nil)
		r.RemoteAddr = "127.0.0.1:1"
		if forwarded != "" {
			r.Header.Set("Cf-Connecting-Ip", forwarded)
		}
		w := httptest.NewRecorder()
		h.Serve(w, r, true, 4)
		return w.Body.String()
	}
	if got := ask("203.0.113.9"); got != `{"status":"ok"}` {
		t.Errorf("forwarded: %s", got)
	}
	if got := ask(""); !strings.Contains(got, "eth0") {
		t.Errorf("this machine: %s", got)
	}
}
