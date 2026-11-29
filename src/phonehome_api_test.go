package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/auth"
)

func TestMyAddressAPI(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/api/info/myaddress", nil)
	r.RemoteAddr = "198.51.100.7:4242"
	w := httptest.NewRecorder()
	HandleMyAddress(w, r)
	var got map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got["direct"] != "198.51.100.7" {
		t.Fatalf("body %q: %v", w.Body.String(), err)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Error("the answer must not be cached")
	}
	if c := func() int {
		w := httptest.NewRecorder()
		HandleMyAddress(w, httptest.NewRequest(http.MethodPost, "/api/info/myaddress", nil))
		return w.Code
	}(); c != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d, want 405", c)
	}
	if !auth.ViewerAllowed("GET", "/api/info/myaddress") {
		t.Error("a read-only account may read its own address")
	}
	if auth.ViewerAllowed("POST", "/api/info/myaddress") {
		t.Error("a read-only account must not POST here")
	}
}
