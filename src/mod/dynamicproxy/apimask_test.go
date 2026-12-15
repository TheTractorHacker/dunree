package dynamicproxy

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy/rewrite"
)

// fillSentinels sets every exported, serialised string of v to a unique value that names its path.
func fillSentinels(v reflect.Value, path string, seen map[reflect.Type]int, paths map[string]string) {
	switch v.Kind() {
	case reflect.Ptr:
		if v.IsNil() {
			if seen[v.Type().Elem()] > 0 {
				return
			}
			v.Set(reflect.New(v.Type().Elem()))
		}
		fillSentinels(v.Elem(), path, seen, paths)
	case reflect.Struct:
		t := v.Type()
		if seen[t] > 1 {
			return
		}
		seen[t]++
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() || f.Tag.Get("json") == "-" {
				continue
			}
			fillSentinels(v.Field(i), path+"."+f.Name, seen, paths)
		}
		seen[t]--
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return
		}
		s := reflect.MakeSlice(v.Type(), 1, 1)
		fillSentinels(s.Index(0), path, seen, paths)
		v.Set(s)
	case reflect.Map:
		if v.Type().Key().Kind() != reflect.String {
			return
		}
		m := reflect.MakeMap(v.Type())
		e := reflect.New(v.Type().Elem()).Elem()
		fillSentinels(e, path+"[]", seen, paths)
		m.SetMapIndex(reflect.ValueOf("k").Convert(v.Type().Key()), e)
		v.Set(m)
	case reflect.String:
		s := "SENT~" + path + "~"
		v.SetString(s)
		paths[path] = s
	}
}

// A field that looks like a secret has to be masked for viewers, read tokens and plugins. A new field named like
// one fails here until MaskSecretsForAPI handles it or it is listed as public on purpose.
var secretLookingField = regexp.MustCompile(`(?i)secret|password|passwd|token|apikey|api_key|private|credential|hash$|^code$`)

// public on purpose (the name matches the pattern but the value is no secret)
var publicOnPurpose = []string{
	"ProxyEndpoint.HeaderRewriteRules.PermissionPolicy.", //Permissions-Policy feature names
}

func TestMaskSecretsForAPIHidesEverySecretLookingField(t *testing.T) {
	live := &ProxyEndpoint{}
	paths := map[string]string{}
	fillSentinels(reflect.ValueOf(live).Elem(), "ProxyEndpoint", map[reflect.Type]int{}, paths)
	if len(paths) < 100 {
		t.Fatalf("the reflection fill found only %d string fields", len(paths))
	}
	//CopyEndpoint is a JSON round trip: it is what the API handlers pass in
	before, _ := json.Marshal(live)
	cp := CopyEndpoint(live)
	if cp == nil {
		t.Fatal("copy failed")
	}
	cp.MaskSecretsForAPI()
	out, _ := json.Marshal(cp)
	answer := string(out)
	checked := 0
	for path, sentinel := range paths {
		name := strings.TrimSuffix(path[strings.LastIndex(path, ".")+1:], "[]") //the field name, not the whole path
		if !secretLookingField.MatchString(name) {
			continue
		}
		skip := false
		for _, p := range publicOnPurpose {
			if strings.HasPrefix(path, p) {
				skip = true
			}
		}
		if skip {
			continue
		}
		checked++
		if strings.Contains(answer, sentinel) {
			t.Errorf("%s leaks into the answer for viewers: mask it in MaskSecretsForAPI (apimask.go) or list it as public on purpose", path)
		}
	}
	if checked < 4 {
		t.Fatalf("only %d secret-looking fields were checked, the pattern does not match anything", checked)
	}
	//normal fields stay visible
	for _, path := range []string{"ProxyEndpoint.RootOrMatchingDomain", "ProxyEndpoint.CaptchaConfig.SiteKey", "ProxyEndpoint.AuthenticationProvider.BasicAuthCredentials.Username"} {
		if !strings.Contains(answer, paths[path]) {
			t.Errorf("%s must stay visible", path)
		}
	}
	//the live rule is untouched
	after, _ := json.Marshal(live)
	if string(before) != string(after) {
		t.Fatal("masking changed the live endpoint")
	}
}

func TestMaskSecretsForAPISpecificValues(t *testing.T) {
	live := &ProxyEndpoint{
		RootOrMatchingDomain: "a.example.com",
		CaptchaConfig:        &CaptchaConfig{Provider: 2, SiteKey: "pub", SecretKey: "HMAC-KEY"},
		Script:               &ScriptConfig{Enabled: true, Mode: "handler", Code: "return secret_token", TimeoutMs: 50},
		HeaderRewriteRules: &HeaderRewriteRules{UserDefinedHeaders: []*rewrite.UserDefinedHeader{
			{Key: "Authorization", Value: "Bearer UPSTREAM-TOKEN"},
			{Key: "X-Upstream-Key", Value: "KEY-1"},
			{Key: "X-Forwarded-Proto", Value: "https"},
			{Key: "X-Remove", IsRemove: true},
		}},
		AuthenticationProvider: &AuthenticationProvider{ForwardAuthURL: "https://svc:URLPASS@auth.local/verify"},
	}
	cp := CopyEndpoint(live)
	cp.MaskSecretsForAPI()
	js, _ := json.Marshal(cp)
	for _, leak := range []string{"HMAC-KEY", "return secret_token", "UPSTREAM-TOKEN", "KEY-1", "URLPASS"} {
		if strings.Contains(string(js), leak) {
			t.Errorf("answer leaks %q: %s", leak, js)
		}
	}
	for _, keep := range []string{"pub", "X-Forwarded-Proto", "https", "svc", "auth.local/verify", `"Enabled":true`, `"TimeoutMs":50`} {
		if !strings.Contains(string(js), keep) {
			t.Errorf("answer lost %q: %s", keep, js)
		}
	}
	if cp.CaptchaConfig.SecretKey != APIMaskedValue {
		t.Fatalf("captcha key mask: %q", cp.CaptchaConfig.SecretKey)
	}
	if live.CaptchaConfig.SecretKey != "HMAC-KEY" || live.Script.Code == "" || live.HeaderRewriteRules.UserDefinedHeaders[0].Value == "" {
		t.Fatal("the live rule was changed")
	}
}

func TestKeepStoredCaptchaSecret(t *testing.T) {
	stored := &CaptchaConfig{Provider: 2, SecretKey: "OLD"}
	for _, posted := range []string{"", APIMaskedValue} {
		next := &CaptchaConfig{Provider: 2, SecretKey: posted}
		KeepStoredCaptchaSecret(next, stored)
		if next.SecretKey != "OLD" {
			t.Errorf("posted %q: key %q, want the stored one", posted, next.SecretKey)
		}
	}
	changed := &CaptchaConfig{Provider: 2, SecretKey: "NEW"}
	KeepStoredCaptchaSecret(changed, stored)
	if changed.SecretKey != "NEW" {
		t.Fatal("a new key must win")
	}
	other := &CaptchaConfig{Provider: 1, SecretKey: APIMaskedValue}
	KeepStoredCaptchaSecret(other, stored)
	if other.SecretKey != "" {
		t.Fatalf("the mask must never become another provider's key: %q", other.SecretKey)
	}
	KeepStoredCaptchaSecret(nil, stored)
	KeepStoredCaptchaSecret(&CaptchaConfig{}, nil)
}

func TestSensitiveHeaderName(t *testing.T) {
	for _, n := range []string{"Authorization", "authorization", "Proxy-Authorization", "Cookie", "X-Api-Key", "X-Auth-Token", "X-Gitlab-Token", "X-Hub-Signature", "My-Secret", "X-Upstream-Key", "X_Api_Key", "X-Custom-Password", "X-Session-Id"} {
		if !SensitiveHeaderName(n) {
			t.Errorf("%q should be sensitive", n)
		}
	}
	for _, n := range []string{"X-Forwarded-Proto", "Cache-Control", "X-Frame-Options", "Strict-Transport-Security", "Content-Security-Policy", "X-Request-Id"} {
		if SensitiveHeaderName(n) {
			t.Errorf("%q should not be sensitive", n)
		}
	}
}

func TestOpsMaskCopy(t *testing.T) {
	ops := &OpsConfig{StaticResponses: []*StaticResponse{{Name: "r", Path: "/x", Headers: []StaticHeader{{Name: "X-Api-Key", Value: "K"}, {Name: "X-Ok", Value: "v"}}}}}
	cp := CopyOps(ops)
	cp.MaskSecretsForAPI()
	if cp.StaticResponses[0].Headers[0].Value != APIMaskedValue || cp.StaticResponses[0].Headers[1].Value != "v" {
		t.Fatalf("%+v", cp.StaticResponses[0].Headers)
	}
	if ops.StaticResponses[0].Headers[0].Value != "K" {
		t.Fatal("live ops changed")
	}
	if CopyOps(nil) != nil {
		t.Fatal("nil must stay nil")
	}
	_ = fmt.Sprint()
}

// Rules created by older versions carry nil sub-structs: masking must not panic on them.
func TestMaskSecretsForAPIOnSparseEndpoints(t *testing.T) {
	var nilEp *ProxyEndpoint
	nilEp.MaskSecretsForAPI()
	(&ProxyEndpoint{}).MaskSecretsForAPI()
	(&ProxyEndpoint{HeaderRewriteRules: &HeaderRewriteRules{}, Ops: &OpsConfig{StaticResponses: []*StaticResponse{nil}}, AuthenticationProvider: &AuthenticationProvider{BasicAuthCredentials: []*BasicAuthCredentials{nil}}}).MaskSecretsForAPI()
}
