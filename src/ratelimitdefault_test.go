package main

import (
	"testing"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy"
)

func TestNewSiteRateLimitDefault(t *testing.T) {
	d := newSiteRateLimit{Enabled: true, Rate: 50, Burst: 300, Mode: "slow"}

	silent := &dynamicproxy.ProxyEndpoint{}
	applyNewSiteRateLimit(map[string][]string{}, silent, d)
	if !silent.RequireRateLimit || silent.RateLimit != 50 || silent.RateLimitBurst != 300 || silent.RateLimitMode != "slow" {
		t.Errorf("a request that says nothing gets the default: %+v", silent)
	}
	off := &dynamicproxy.ProxyEndpoint{}
	applyNewSiteRateLimit(map[string][]string{"rate": {"false"}}, off, d)
	if off.RequireRateLimit {
		t.Error("turned on although the form said no")
	}
	own := &dynamicproxy.ProxyEndpoint{RequireRateLimit: true, RateLimit: 9}
	applyNewSiteRateLimit(map[string][]string{"rate": {"true"}, "ratenum": {"9"}, "ratemode": {""}}, own, d)
	if own.RateLimit != 9 || own.RateLimitBurst != 300 || own.RateLimitMode != "" {
		t.Errorf("what the request says wins: %+v", own)
	}
	none := &dynamicproxy.ProxyEndpoint{}
	applyNewSiteRateLimit(map[string][]string{}, none, newSiteRateLimit{Rate: 50})
	if none.RequireRateLimit {
		t.Error("a switched off default changed a site")
	}
}
