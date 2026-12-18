package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func fwdPost(addr string) *httptest.ResponseRecorder {
	form := url.Values{"address": {addr}}
	req := httptest.NewRequest(http.MethodPost, "/api/sso/forward-auth/test", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	HandleForwardAuthTest(rec, req)
	return rec
}

func TestForwardAuthTestRefusesBadDestinations(t *testing.T) {
	for _, a := range []string{"", "ftp://auth.lan", "http://169.254.169.254/latest/meta-data", "http://0.0.0.0:80/", "http://user:pw@auth.lan/", "javascript:alert(1)"} {
		rec := fwdPost(a)
		if strings.Contains(rec.Body.String(), `"ok":true`) {
			t.Fatalf("%q was accepted: %s", a, rec.Body.String())
		}
	}
	if got := fwdPostGet(); got != http.StatusMethodNotAllowed {
		t.Fatalf("GET answered %d", got)
	}
}

func fwdPostGet() int {
	rec := httptest.NewRecorder()
	HandleForwardAuthTest(rec, httptest.NewRequest(http.MethodGet, "/api/sso/forward-auth/test", nil))
	return rec.Code
}

func TestForwardAuthTestReachesALocalServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer srv.Close()
	rec := fwdPost(srv.URL)
	if !strings.Contains(rec.Body.String(), `"ok":true`) || !strings.Contains(rec.Body.String(), `"status":401`) {
		t.Fatalf("local login server not reached: %s", rec.Body.String())
	}
}
