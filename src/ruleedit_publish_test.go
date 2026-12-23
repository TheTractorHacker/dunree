package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// A change made to the copy of a rule has to be published: it must be in force at once and still be
// there for the next change, not only be written to disk.
func TestHeaderRuleChangesArePublished(t *testing.T) {
	router := setupEditTest(t)
	post := func(handler http.HandlerFunc, form url.Values) {
		t.Helper()
		form.Set("domain", "app.example.com")
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handler(w, r)
		if body := w.Body.String(); strings.Contains(body, "error") {
			t.Fatalf("refused: %s", body)
		}
	}
	names := func() string {
		t.Helper()
		ep, err := router.LoadProxy("app.example.com")
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		if ep.HeaderRewriteRules != nil {
			for _, h := range ep.HeaderRewriteRules.UserDefinedHeaders {
				out = append(out, h.Key)
			}
		}
		return strings.Join(out, ",")
	}
	for _, name := range []string{"X-First", "X-Second"} {
		post(HandleCustomHeaderAdd, url.Values{"type": {"add"}, "direction": {"toOrigin"}, "name": {name}, "value": {"1"}})
	}
	if got := names(); got != "X-First,X-Second" {
		t.Fatalf("after adding two headers the rule in force has %q", got)
	}
	post(HandleCustomHeaderRemove, url.Values{"name": {"X-First"}})
	if got := names(); got != "X-Second" {
		t.Fatalf("after removing one the rule in force has %q", got)
	}
}
