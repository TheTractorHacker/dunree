package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy"
)

func TestAPIv1RateLimitAnalyticsAuthAndScope(t *testing.T) {
	_, h, cap, ro, rw := v1TestSetup(t)
	const p = "/api/v1/proxy/ratelimit/analytics?host=app.example.com"
	if w := v1Do(h, "GET", p, "", ""); w.Code != 401 {
		t.Fatalf("no token: %d, want 401", w.Code)
	}
	if w := v1Do(h, "GET", p, "zrx_notatoken", ""); w.Code != 401 && w.Code != 403 {
		t.Fatalf("bad token: %d", w.Code)
	}
	if w := v1Do(h, "GET", p, ro, ""); w.Code != 200 || cap.path != "/api/proxy/ratelimit/analytics" || cap.query.Get("host") != "app.example.com" {
		t.Fatalf("read token: %d path %q query %v", w.Code, cap.path, cap.query)
	}
	//read only: no way to write through it, with any token
	for _, tok := range []string{ro, rw} {
		if w := v1Do(h, "POST", "/api/v1/proxy/ratelimit/analytics", tok, `{"host":"a"}`); w.Code == 200 {
			t.Fatalf("POST reached the analytics with a token")
		}
	}
}

func TestRateLimitAnalyticsHandler(t *testing.T) {
	old := dynamicProxyRouter
	defer func() { dynamicProxyRouter = old }()
	call := func(method, target string) (int, map[string]interface{}, http.Header) {
		w := httptest.NewRecorder()
		HandleRateLimitAnalytics(w, httptest.NewRequest(method, target, nil))
		var out map[string]interface{}
		json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out, w.Header()
	}
	dynamicProxyRouter = nil
	if _, out, _ := call("GET", "/api/proxy/ratelimit/analytics?host=a.example.com"); out["error"] == nil {
		t.Fatal("no router must be an error")
	}
	dynamicProxyRouter = &dynamicproxy.Router{ProxyEndpoints: &sync.Map{}}
	dynamicProxyRouter.ProxyEndpoints.Store("a.example.com", &dynamicproxy.ProxyEndpoint{RootOrMatchingDomain: "a.example.com", RequireRateLimit: true, RateLimit: 30, RateLimitBurst: 0})
	if _, out, _ := call("GET", "/api/proxy/ratelimit/analytics"); out["error"] == nil {
		t.Fatal("missing host must be an error")
	}
	if _, out, _ := call("GET", "/api/proxy/ratelimit/analytics?host=nope.example.com"); out["error"] == nil {
		t.Fatal("unknown site must be an error")
	}
	if _, out, _ := call("POST", "/api/proxy/ratelimit/analytics?host=a.example.com"); out["error"] == nil {
		t.Fatal("POST must be refused")
	}
	_, out, hdr := call("GET", "/api/proxy/ratelimit/analytics?host=a.example.com")
	if out["error"] != nil || out["enabled"] != true || out["rate"].(float64) != 30 || out["burst"].(float64) != 30 {
		t.Fatalf("answer %v", out)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Fatal("analytics must not be cached")
	}
	if adv := out["advice"].(map[string]interface{}); adv["state"] != "nodata" {
		t.Fatalf("advice %v", adv)
	}
	if _, ok := out["hour"].([]interface{}); !ok {
		t.Fatal("hour must be an array, not null")
	}
}
