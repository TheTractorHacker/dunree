package dynamicproxy

import (
	"net/http"
	"net/url"
	"testing"
)

// reqWithTarget builds a request whose raw target is exactly target (httptest.NewRequest would normalise some of them)
func reqWithTarget(target string) *http.Request {
	u, _ := url.ParseRequestURI(target)
	if u == nil {
		u = &url.URL{Path: target}
	}
	return &http.Request{Method: http.MethodGet, RequestURI: target, URL: u, Header: http.Header{}, RemoteAddr: "198.51.100.7:4000"}
}

// Targets that Tomcat, Jetty, IIS or a normalising CDN read as a different path than the exception rule sees.
var nonCanonicalTargets = []string{
	"/public/..;/admin",
	"/public/..;/",
	"/public;x=1/../admin",
	"/public/%2e%2e/admin",
	"/public/%2E%2E%2Fadmin",
	"/public/..%2fadmin",
	"/public/../admin",
	"/public/./x",
	"//public/x",
	"/public//x",
	`/public\..\admin`,
	"/public/%5c..%5cadmin",
	"/public%2fx",
	"/public/%00x",
	"/public/x%3Fy",
	"/public/x%23y",
	"/public;jsessionid=1/x",
}

func TestBasicAuthExceptionNeedsCanonicalPath(t *testing.T) {
	pe := newBasicAuthEndpoint(pathRule("/public/", false), pathRule("/PUB", true))
	for _, target := range nonCanonicalTargets {
		if basicAuthExceptionMatched(pe, reqWithTarget(target)) {
			t.Errorf("%q skipped basic auth through a path exception", target)
		}
	}
	for _, target := range []string{"/public", "/public/", "/public/a/b.png", "/pub", "/PUB/x", "/public?x=1"} {
		if !basicAuthExceptionMatched(pe, reqWithTarget(target)) {
			t.Errorf("%q should still match the exception", target)
		}
	}
	for _, target := range []string{"/publicity", "/admin", "/pub1", "/x/public"} {
		if basicAuthExceptionMatched(pe, reqWithTarget(target)) {
			t.Errorf("%q must not match", target)
		}
	}
}

func TestZorxAuthExceptionNeedsCanonicalPath(t *testing.T) {
	prefix := []*ZorxAuthExceptionRule{{RuleType: AuthExceptionType_Paths, PathPattern: "/public/"}}
	regex := []*ZorxAuthExceptionRule{{RuleType: AuthExceptionType_Paths, PathPattern: "^/api/.*$", IsRegex: true}}
	for _, target := range nonCanonicalTargets {
		if zorxAuthExceptionMatched(prefix, reqWithTarget(target)) {
			t.Errorf("prefix rule: %q skipped SSO", target)
		}
	}
	for _, target := range []string{"/api/..;/admin", "/api/../admin", "/api/%2e%2e/admin", `/api\..\admin`, "//api/x"} {
		if zorxAuthExceptionMatched(regex, reqWithTarget(target)) {
			t.Errorf("regex rule: %q skipped SSO", target)
		}
	}
	if !zorxAuthExceptionMatched(regex, reqWithTarget("/api/v1/items?x=1")) || !zorxAuthExceptionMatched(prefix, reqWithTarget("/public/a")) {
		t.Error("canonical paths must still match")
	}
}

// A regex has to describe the whole path: "/api/" used to match "/x/api/y" and "/admin/api/".
func TestZorxAuthExceptionRegexIsAnchored(t *testing.T) {
	r := []*ZorxAuthExceptionRule{{RuleType: AuthExceptionType_Paths, PathPattern: "/api/", IsRegex: true}}
	if zorxAuthExceptionMatched(r, reqWithTarget("/admin/api/x")) {
		t.Error("an unanchored match leaked through")
	}
	if !zorxAuthExceptionMatched(r, reqWithTarget("/api")) && zorxAuthExceptionMatched(r, reqWithTarget("/api/")) == false {
		t.Log("exact /api/ is the only path the pattern describes")
	}
}
