package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy"
)

// Answers that viewers and read-only API tokens get must not carry any secret that opens something.
func TestSanitizedEndpointHidesSecrets(t *testing.T) {
	secret := strings.Repeat("ab", 16)
	live := &dynamicproxy.ProxyEndpoint{
		RootOrMatchingDomain: "a.example.com",
		AuthenticationProvider: &dynamicproxy.AuthenticationProvider{
			BasicAuthCredentials: []*dynamicproxy.BasicAuthCredentials{{Username: "bob", PasswordHash: "HASH-1"}},
		},
		HeaderRules:     []*dynamicproxy.HeaderRule{{Name: "X-Key", Values: []string{"HEADER-SECRET"}}},
		RateLimitExempt: &dynamicproxy.RateLimitExempt{Paths: []string{"/relay"}, Secret: secret},
	}
	cp := sanitizedEndpointForAPI(live)
	js, _ := json.Marshal(cp)
	for _, leak := range []string{"HASH-1", "HEADER-SECRET", secret} {
		if strings.Contains(string(js), leak) {
			t.Fatalf("answer leaks %q: %s", leak, js)
		}
	}
	if cp.RateLimitExempt == nil || len(cp.RateLimitExempt.Paths) != 1 || cp.RateLimitExempt.Paths[0] != "/relay" {
		t.Fatalf("the rest of the exemption list must stay visible: %+v", cp.RateLimitExempt)
	}
	// the live rule keeps everything it needs to work
	if live.RateLimitExempt.Secret != secret || live.HeaderRules[0].Values[0] != "HEADER-SECRET" ||
		live.AuthenticationProvider.BasicAuthCredentials[0].PasswordHash != "HASH-1" {
		t.Fatal("sanitising changed the live rule")
	}
}

func TestMaskRateLimitExemptSecretNoList(t *testing.T) {
	var nilEp *dynamicproxy.ProxyEndpoint
	nilEp.MaskRateLimitExemptSecret()
	(&dynamicproxy.ProxyEndpoint{}).MaskRateLimitExemptSecret()
}
