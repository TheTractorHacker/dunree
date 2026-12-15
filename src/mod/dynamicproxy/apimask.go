// Copyright (c) 2026 Foley IT. Part of Dunree, licensed under AGPL-3.0. This file is new in Dunree.

package dynamicproxy

import (
	"encoding/json"
	"net/url"
	"strings"
)

/*
	apimask.go

	ONE place that removes every secret from an endpoint before it is serialised for a reader who must not
	use it: /api/proxy/list, /api/proxy/detail, /api/v1/proxy-rules, the plugin API. The readers are
	viewer accounts, read-scope API tokens and plugins.

	It works on a COPY (CopyEndpoint is a JSON round trip, so nothing is shared with the live rule). What is masked:

	  - basic auth password hashes                       (blanked, the user names stay)
	  - header rule values of "equals" rules              (blanked)
	  - the rate limit exemption secret                   (blanked, hasSecret comes from the exemption API)
	  - the CAPTCHA secret key                            (APIMaskedValue; the editor posts it back to keep the stored key)
	  - the Lua script source                             (blanked; admins read it from /api/proxy/script/get)
	  - values of custom and static response headers whose NAME says they carry a credential
	  - the password of a user:password@ part in the forward auth and Sablier URLs

	apimask_test.go walks every string field of ProxyEndpoint by reflection and fails when a field that looks
	like a secret is neither masked here nor listed as public on purpose, so a field added later cannot leak silently.
*/

// APIMaskedValue stands in for a stored secret in answers. A form that posts it back keeps the stored value.
const APIMaskedValue = "********"

// MaskSecretsForAPI removes the secrets from this endpoint value. Call it on a CopyEndpoint copy only.
func (pe *ProxyEndpoint) MaskSecretsForAPI() {
	if pe == nil {
		return
	}
	if ap := pe.AuthenticationProvider; ap != nil {
		kept := []*BasicAuthCredentials{}
		for _, user := range ap.BasicAuthCredentials {
			if user == nil {
				continue
			}
			kept = append(kept, &BasicAuthCredentials{Username: user.Username})
		}
		ap.BasicAuthCredentials = kept
		ap.ForwardAuthURL = maskURLPassword(ap.ForwardAuthURL)
	}
	pe.MaskHeaderRuleSecrets()
	pe.MaskRateLimitExemptSecret()
	if pe.CaptchaConfig != nil && pe.CaptchaConfig.SecretKey != "" {
		pe.CaptchaConfig.SecretKey = APIMaskedValue
	}
	if pe.Script != nil {
		pe.Script.Code = ""
	}
	if pe.HeaderRewriteRules != nil {
		for _, h := range pe.HeaderRewriteRules.UserDefinedHeaders {
			if h != nil && h.Value != "" && SensitiveHeaderName(h.Key) {
				h.Value = APIMaskedValue
			}
		}
	}
	pe.Ops.MaskSecretsForAPI()
	if pe.Sablier != nil {
		pe.Sablier.Config.URL = maskURLPassword(pe.Sablier.Config.URL)
	}
}

// MaskSecretsForAPI masks the credential-looking header values of the static responses. Call it on a copy
// (CopyOps).
func (o *OpsConfig) MaskSecretsForAPI() {
	if o == nil {
		return
	}
	for _, sr := range o.StaticResponses {
		if sr == nil {
			continue
		}
		for j := range sr.Headers {
			if sr.Headers[j].Value != "" && SensitiveHeaderName(sr.Headers[j].Name) {
				sr.Headers[j].Value = APIMaskedValue
			}
		}
	}
}

// CopyOps returns a deep copy of an ops config (a JSON round trip, runtime state excluded). nil stays nil.
func CopyOps(o *OpsConfig) *OpsConfig {
	if o == nil {
		return nil
	}
	js, err := json.Marshal(o)
	if err != nil {
		return &OpsConfig{}
	}
	var c OpsConfig
	if json.Unmarshal(js, &c) != nil {
		return &OpsConfig{}
	}
	return &c
}

// SensitiveHeaderName reports whether a header of this name is likely to carry a credential.
func SensitiveHeaderName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token":
		return true
	}
	for _, part := range []string{"token", "secret", "password", "passwd", "apikey", "api-key", "api_key", "credential", "session", "signature", "private"} {
		if strings.Contains(n, part) {
			return true
		}
	}
	return strings.HasSuffix(n, "-key") || strings.HasSuffix(n, "_key") || strings.HasSuffix(n, "-auth") || strings.HasPrefix(n, "x-auth")
}

func maskURLPassword(raw string) string {
	if raw == "" || !strings.Contains(raw, "@") {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	if _, has := u.User.Password(); !has {
		return raw
	}
	u.User = url.UserPassword(u.User.Username(), APIMaskedValue)
	return u.String()
}

// KeepStoredCaptchaSecret keeps the stored CAPTCHA secret key when an edit posts the mask or nothing (the answers
// never carry the real key). A different provider needs its own key, so the stored one is not carried over then.
func KeepStoredCaptchaSecret(next, stored *CaptchaConfig) {
	if next == nil || stored == nil {
		return
	}
	if k := strings.TrimSpace(next.SecretKey); k != "" && k != APIMaskedValue {
		return
	}
	next.SecretKey = strings.TrimSpace(next.SecretKey)
	if stored.Provider == next.Provider {
		next.SecretKey = stored.SecretKey
	} else if next.SecretKey == APIMaskedValue {
		next.SecretKey = ""
	}
}
