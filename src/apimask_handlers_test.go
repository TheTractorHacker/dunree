package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy"
	"github.com/TheTractorHacker/dunree/mod/dynamicproxy/rewrite"
)

// The editor gets the CAPTCHA key masked and posts the mask (or nothing) back for an unchanged key: the stored key stays.
func TestEditKeepsStoredCaptchaSecretWhenMaskPostedBack(t *testing.T) {
	for name, posted := range map[string]string{"mask": dynamicproxy.APIMaskedValue, "empty": "", "spaces": "  "} {
		t.Run(name, func(t *testing.T) {
			router := setupEditTest(t)
			out := postEdit(t, url.Values{"rootname": {"app.example.com"}, "captcha": {"true"}, "captchaProvider": {"0"}, "captchaSiteKey": {"site"},
				"captchaSecretKey": {posted}, "captchaSessionDuration": {"3600"}})
			ep, err := router.LoadProxy("app.example.com")
			if err != nil {
				t.Fatal(err)
			}
			if ep.CaptchaConfig == nil || ep.CaptchaConfig.SecretKey != "secret" {
				t.Fatalf("stored key lost: %v (answer %s)", ep.CaptchaConfig, out)
			}
		})
	}
	router := setupEditTest(t)
	postEdit(t, url.Values{"rootname": {"app.example.com"}, "captcha": {"true"}, "captchaProvider": {"0"}, "captchaSiteKey": {"site"},
		"captchaSecretKey": {"brand-new"}, "captchaSessionDuration": {"3600"}})
	if ep, _ := router.LoadProxy("app.example.com"); ep.CaptchaConfig.SecretKey != "brand-new" {
		t.Fatalf("a new key must replace the stored one: %q", ep.CaptchaConfig.SecretKey)
	}
}

func TestListAnswerNeverCarriesTheStoredSecrets(t *testing.T) {
	router := setupEditTest(t)
	ep, _ := router.LoadProxy("app.example.com")
	ep.Script = &dynamicproxy.ScriptConfig{Enabled: true, Code: "return 'LUA-SECRET'"}
	ep.RateLimitExempt = &dynamicproxy.RateLimitExempt{Secret: strings.Repeat("cd", 32)}
	ep.HeaderRewriteRules = &dynamicproxy.HeaderRewriteRules{UserDefinedHeaders: []*rewrite.UserDefinedHeader{{Key: "Authorization", Value: "Bearer UP-TOKEN"}}}
	w := httptest.NewRecorder()
	ReverseProxyList(w, httptest.NewRequest(http.MethodGet, "/api/proxy/list?type=host", nil))
	for _, leak := range []string{"LUA-SECRET", "UP-TOKEN", strings.Repeat("cd", 32), `"SecretKey":"secret"`} {
		if strings.Contains(w.Body.String(), leak) {
			t.Fatalf("list answer leaks %q: %s", leak, w.Body.String())
		}
	}
	w = httptest.NewRecorder()
	ReverseProxyListDetail(w, httptest.NewRequest(http.MethodGet, "/api/proxy/detail?type=host&epname=app.example.com", nil))
	if strings.Contains(w.Body.String(), "LUA-SECRET") || strings.Contains(w.Body.String(), `"SecretKey":"secret"`) {
		t.Fatalf("detail answer leaks: %s", w.Body.String())
	}
	if ep.CaptchaConfig.SecretKey != "secret" || ep.Script.Code == "" {
		t.Fatal("the live rule was changed")
	}
}

// Header values that look like credentials are shown only to a signed-in administrator.
func TestCustomHeaderListMasksCredentialsForNonAdmins(t *testing.T) {
	router := setupEditTest(t)
	ep, _ := router.LoadProxy("app.example.com")
	ep.HeaderRewriteRules = &dynamicproxy.HeaderRewriteRules{UserDefinedHeaders: []*rewrite.UserDefinedHeader{
		{Key: "Authorization", Value: "Bearer UP-TOKEN"}, {Key: "X-Forwarded-Proto", Value: "https"}}}
	get := func() []*rewrite.UserDefinedHeader {
		w := httptest.NewRecorder()
		HandleCustomHeaderList(w, httptest.NewRequest(http.MethodGet, "/api/proxy/header/list?type=host&domain=app.example.com", nil))
		var list []*rewrite.UserDefinedHeader
		if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
			t.Fatalf("%v: %s", err, w.Body.String())
		}
		return list
	}
	oldReq, oldAgent := requireAuth, authAgent
	t.Cleanup(func() { requireAuth, authAgent = oldReq, oldAgent })

	requireAuth, authAgent = true, nil //no session: a plugin, a token, a viewer
	if l := get(); len(l) != 2 || l[0].Value != dynamicproxy.APIMaskedValue || l[1].Value != "https" {
		t.Fatalf("masking: %+v", l)
	}
	requireAuth = false //-noauth: everybody is the administrator
	if l := get(); l[0].Value != "Bearer UP-TOKEN" {
		t.Fatalf("-noauth shows the real value: %+v", l)
	}
	if ep.HeaderRewriteRules.UserDefinedHeaders[0].Value != "Bearer UP-TOKEN" {
		t.Fatal("the live header was changed")
	}
}
