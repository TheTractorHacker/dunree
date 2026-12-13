package main

import (
	"github.com/TheTractorHacker/dunree/mod/dynamicproxy"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAPIv1RateLimitExemptScopes(t *testing.T) {
	_, h, cap, ro, rw := v1TestSetup(t)
	const p = "/api/v1/proxy/ratelimit/exempt"
	if w := v1Do(h, "GET", p+"?host=a", "", ""); w.Code != 401 {
		t.Fatalf("no token: %d", w.Code)
	}
	if w := v1Do(h, "GET", p+"?host=a.example.com", ro, ""); w.Code != 200 || cap.path != "/api/proxy/ratelimit/exempt" || cap.query.Get("host") != "a.example.com" {
		t.Fatalf("read token: %d %q", w.Code, cap.path)
	}
	if w := v1Do(h, "POST", p, ro, `{"host":"a","action":"add","network":"1.2.3.4"}`); w.Code != 403 {
		t.Fatalf("a read only token must not change exemptions: %d", w.Code)
	}
	if w := v1Do(h, "POST", p, rw, `{"host":"a.example.com","action":"add","network":"1.2.3.4"}`); w.Code != 200 || cap.method != "POST" || cap.form.Get("action") != "add" || cap.form.Get("network") != "1.2.3.4" {
		t.Fatalf("read-write token: %d %+v", w.Code, cap)
	}
}

func TestSurroundingNetwork(t *testing.T) {
	for in, want := range map[string]string{"203.0.113.77": "203.0.113.0/24", "2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64", "::ffff:198.51.100.9": "198.51.100.0/24", "junk": ""} {
		if got := surroundingNetwork(in); got != want {
			t.Errorf("%s: %q want %q", in, got, want)
		}
	}
}

func TestSplitPathList(t *testing.T) {
	got := splitPathList("/a, /b\n/c\r\n\n")
	if strings.Join(got, "|") != "/a|/b|/c" {
		t.Fatalf("%v", got)
	}
}

func TestApplyRateExemptForm(t *testing.T) {
	form := func(v string) *httptest.ResponseRecorder { return nil }
	_ = form
	ep := newExemptTestEP()
	r := authProviderForm(url.Values{"rateexempt": {`{"Entries":[{"Network":"203.0.113.0/24","Note":"phone"}],"Paths":["/relay"],"SkipStreams":true,"Secret":"deadbeef"}`}})
	if err := applyRateExemptForm(r, ep); err != nil {
		t.Fatal(err)
	}
	if ep.RateLimitExempt == nil || len(ep.RateLimitExempt.Entries) != 1 || ep.RateLimitExempt.Secret != "" {
		t.Fatalf("the form can never set a secret: %+v", ep.RateLimitExempt)
	}
	//absent keeps the list, and the stored secret survives an edit
	ep.RateLimitExempt.Secret = strings.Repeat("ab", 32)
	if err := applyRateExemptForm(authProviderForm(url.Values{}), ep); err != nil || ep.RateLimitExempt.Paths[0] != "/relay" {
		t.Fatalf("absent must keep: %v", err)
	}
	if err := applyRateExemptForm(authProviderForm(url.Values{"rateexempt": {`{"Entries":[],"Paths":["/x"]}`}}), ep); err != nil || ep.RateLimitExempt.Secret == "" || len(ep.RateLimitExempt.Entries) != 0 {
		t.Fatalf("edit must keep the secret and replace the list: %v %+v", err, ep.RateLimitExempt)
	}
	for _, bad := range []string{`not json`, `{"Entries":[{"Network":"0.0.0.0/0"}]}`, `{"Paths":["nope"]}`} {
		if applyRateExemptForm(authProviderForm(url.Values{"rateexempt": {bad}}), ep) == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}

func newExemptTestEP() *dynamicproxy.ProxyEndpoint {
	return &dynamicproxy.ProxyEndpoint{RootOrMatchingDomain: "a.example.com"}
}
