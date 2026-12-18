package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy"
)

func localRateSetup(t *testing.T, fresh bool) {
	t.Helper()
	exposureSetup(t)
	oldR, oldF := dynamicProxyRouter, localRateFreshInstall
	dynamicProxyRouter = &dynamicproxy.Router{}
	localRateFreshInstall = func() bool { return fresh }
	t.Cleanup(func() { dynamicProxyRouter, localRateFreshInstall = oldR, oldF })
	initLocalRateSkip()
}

func localRateCall(method string, form url.Values) *httptest.ResponseRecorder {
	var r *http.Request
	if method == http.MethodPost {
		r = httptest.NewRequest(method, "/api/proxy/ratelimit/local", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(method, "/api/proxy/ratelimit/local", nil)
	}
	w := httptest.NewRecorder()
	HandleRateLimitLocal(w, r)
	return w
}

func localRateView(t *testing.T) rateLocalView {
	t.Helper()
	w := localRateCall(http.MethodGet, nil)
	var v rateLocalView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("%v: %s", err, w.Body.String())
	}
	return v
}

func TestLocalRate_NewInstallStartsOn_ExistingKeepsOff(t *testing.T) {
	localRateSetup(t, true)
	if v := localRateView(t); !v.Enabled || !v.Decided {
		t.Fatalf("a new installation starts with the option on: %+v", v)
	}
	localRateSetup(t, false)
	if v := localRateView(t); v.Enabled || v.Decided || v.Suggest != "" {
		t.Fatalf("an existing installation keeps today's behaviour and is not nagged before anything was refused: %+v", v)
	}
}

func TestLocalRate_ChangeAndPersist(t *testing.T) {
	localRateSetup(t, false)
	if w := localRateCall(http.MethodPost, url.Values{}); !strings.Contains(w.Body.String(), "enable is required") {
		t.Fatalf("an undecided install needs an explicit choice: %s", w.Body.String())
	}
	if w := localRateCall(http.MethodPost, url.Values{"enable": {"true"}, "vpn": {"true"}}); strings.Contains(w.Body.String(), "error") {
		t.Fatal(w.Body.String())
	}
	if v := localRateView(t); !v.Enabled || !v.VPN || !v.Decided {
		t.Fatalf("%+v", v)
	}
	//a restart (reload from the database) keeps it
	dynamicProxyRouter = &dynamicproxy.Router{}
	initLocalRateSkip()
	if v := localRateView(t); !v.Enabled || !v.VPN {
		t.Fatalf("saved setting lost: %+v", v)
	}
	localRateCall(http.MethodPost, url.Values{"enable": {"false"}})
	if v := localRateView(t); v.Enabled || !v.VPN {
		t.Fatalf("turning it off keeps the VPN choice: %+v", v)
	}
	if w := localRateCall(http.MethodDelete, nil); !strings.Contains(w.Body.String(), "method not allowed") {
		t.Fatal("only GET and POST")
	}
}

func TestAPIv1RateLimitLocalScopes(t *testing.T) {
	_, h, cap, ro, rw := v1TestSetup(t)
	const p = "/api/v1/proxy/ratelimit/local"
	if w := v1Do(h, "GET", p, "", ""); w.Code != 401 {
		t.Fatalf("no token: %d", w.Code)
	}
	if w := v1Do(h, "GET", p, ro, ""); w.Code != 200 || cap.path != "/api/proxy/ratelimit/local" {
		t.Fatalf("read token: %d %q", w.Code, cap.path)
	}
	if w := v1Do(h, "POST", p, ro, `{"enable":true}`); w.Code != 403 {
		t.Fatalf("a read only token must not change it: %d", w.Code)
	}
	if w := v1Do(h, "POST", p, rw, `{"enable":true,"vpn":false}`); w.Code != 200 || cap.method != "POST" || cap.form.Get("enable") != "true" {
		t.Fatalf("read-write token: %d %+v", w.Code, cap)
	}
}
