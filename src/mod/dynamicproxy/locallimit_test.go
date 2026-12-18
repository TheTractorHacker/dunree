package dynamicproxy

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func limitedEP(local string) *ProxyEndpoint {
	return &ProxyEndpoint{RootOrMatchingDomain: "local.example.lan", RequireRateLimit: true, RateLimit: 2, RateLimitLocal: local}
}

// hammerR is hammer through the same entry the proxy uses before the limiter (markLocalPeer), so the forwarded header check runs
func hammerR(router *Router, pe *ProxyEndpoint, remote string, hdr map[string]string, n int) int {
	refused := 0
	for i := 0; i < n; i++ {
		r := router.markLocalPeer(newTestRequest(remote, hdr))
		if router.handleRateLimit(httptest.NewRecorder(), r, pe) != nil {
			refused++
		}
	}
	return refused
}

// The reported problem: with nothing set, a LAN visitor is limited like anybody else.
func TestLocalSkip_OffByDefaultLimitsLocalVisitors(t *testing.T) {
	router := newTestRateLimitRouter(t, false)
	for _, remote := range []string{"127.0.0.1:1", "10.1.0.25:1", "192.168.1.5:1", "172.20.0.9:1", "[::1]:1", "[fd00::5]:1", "[fe80::1]:1", "169.254.3.3:1"} {
		if hammerR(router, limitedEP(""), remote, nil, 30) == 0 {
			t.Errorf("%s: expected the limiter to refuse before the option is on", remote)
		}
	}
	if router.LocalRateStats().Refused == 0 {
		t.Error("refusals of the own network must be counted (they drive the suggestion)")
	}
}

func TestLocalSkip_OnSkipsPrivateRangesOnly(t *testing.T) {
	router := newTestRateLimitRouter(t, false)
	router.SetLocalRateSkip(LocalRateSkip{Enabled: true})
	for _, remote := range []string{"127.0.0.1:1", "10.1.0.25:1", "192.168.1.5:1", "172.16.0.9:1", "[::1]:1", "[fd00::5]:1", "[fe80::1]:1", "169.254.3.3:1", "[::ffff:192.168.0.7]:1"} {
		if n := hammerR(router, limitedEP(""), remote, nil, 30); n != 0 {
			t.Errorf("%s should skip the limit, %d refused", remote, n)
		}
	}
	for _, remote := range []string{"203.0.113.9:1", "198.51.100.1:1", "172.32.0.1:1", "11.0.0.1:1", "100.64.1.1:1", "[2001:db8::1]:1"} {
		if hammerR(router, limitedEP(""), remote, nil, 30) == 0 {
			t.Errorf("%s must still be limited", remote)
		}
	}
	if router.LocalRateStats().Skipped == 0 {
		t.Error("skipped requests are counted")
	}
}

func TestLocalSkip_VPNRangeIsSeparate(t *testing.T) {
	router := newTestRateLimitRouter(t, false)
	router.SetLocalRateSkip(LocalRateSkip{Enabled: true})
	if hammerR(router, limitedEP(""), "100.64.5.5:1", nil, 30) == 0 {
		t.Error("100.64.0.0/10 is limited unless the VPN box is ticked")
	}
	router.SetLocalRateSkip(LocalRateSkip{Enabled: true, VPN: true})
	if n := hammerR(router, limitedEP(""), "100.100.5.5:1", nil, 30); n != 0 {
		t.Errorf("VPN address should skip with the VPN box on, %d refused", n)
	}
	if hammerR(router, limitedEP(""), "100.128.0.1:1", nil, 30) == 0 {
		t.Error("100.128.0.1 is outside 100.64.0.0/10")
	}
}

func TestLocalSkip_PerSiteOverride(t *testing.T) {
	router := newTestRateLimitRouter(t, false)
	router.SetLocalRateSkip(LocalRateSkip{Enabled: true})
	if hammerR(router, limitedEP(RateLocalLimit), "192.168.1.5:1", nil, 30) == 0 {
		t.Error("a site set to limit everybody must limit the LAN too")
	}
	router.SetLocalRateSkip(LocalRateSkip{})
	if n := hammerR(router, limitedEP(RateLocalSkip), "192.168.1.6:1", nil, 30); n != 0 {
		t.Errorf("a site set to skip must skip even with the global option off, %d refused", n)
	}
}

// A stranger can write anything into X-Forwarded-For; it must never make them local.
func TestLocalSkip_SpoofedForwardedHeaderIsNotLocal(t *testing.T) {
	router := newTestRateLimitRouter(t, true, "104.16.0.0/13") //trust headers from that proxy only
	router.SetLocalRateSkip(LocalRateSkip{Enabled: true})
	for _, h := range []string{"X-Forwarded-For", "X-Real-Ip", "CF-Connecting-IP", "True-Client-IP"} {
		if hammerR(router, limitedEP(""), "203.0.113.9:1", map[string]string{h: "192.168.1.5"}, 30) == 0 {
			t.Errorf("%s from a public peer pretending to be 192.168.1.5 must be limited", h)
		}
	}
}

// A trusted proxy that forwards a LAN visitor's address: that visitor is local.
func TestLocalSkip_TrustedProxyForwardsLocalVisitor(t *testing.T) {
	router := newTestRateLimitRouter(t, true, "104.16.0.0/13")
	router.SetLocalRateSkip(LocalRateSkip{Enabled: true})
	if n := hammerR(router, limitedEP(""), "104.16.0.5:1", map[string]string{"X-Forwarded-For": "192.168.1.5"}, 30); n != 0 {
		t.Errorf("a LAN visitor behind a trusted proxy should skip the limit, %d refused", n)
	}
	if hammerR(router, limitedEP(""), "104.16.0.5:1", map[string]string{"X-Forwarded-For": "203.0.113.77"}, 30) == 0 {
		t.Error("a public visitor behind a trusted proxy is still limited")
	}
}

// Dunree behind a proxy or tunnel it does not trust: everybody arrives from a private address with forwarded headers.
func TestLocalSkip_UntrustedLocalProxyDoesNotDisableTheLimit(t *testing.T) {
	router := newTestRateLimitRouter(t, true, "104.16.0.0/13")
	router.SetLocalRateSkip(LocalRateSkip{Enabled: true})
	for _, h := range []string{"X-Forwarded-For", "X-Real-Ip", "Forwarded", "CF-Connecting-IP"} {
		if hammerR(router, limitedEP(""), "10.0.0.2:1", map[string]string{h: "203.0.113.50"}, 30) == 0 {
			t.Errorf("a request from an untrusted local proxy carrying %s must be limited", h)
		}
	}
	if router.LocalRateStats().Ambiguous == 0 {
		t.Error("the owner is told about forwarded headers from a local peer")
	}
	//a plain LAN client (no forwarded headers) is still local
	if n := hammerR(router, limitedEP(""), "10.0.0.3:1", nil, 30); n != 0 {
		t.Errorf("a plain LAN visitor skips, %d refused", n)
	}
}

func TestLocalSkip_PathRuleAndRulesetLimits(t *testing.T) {
	router := newTestRateLimitRouter(t, false)
	router.SetLocalRateSkip(LocalRateSkip{Enabled: true})
	pe := limitedEP("")
	r := router.markLocalPeer(newTestRequest("10.1.0.30:1", nil))
	if !router.skipLocal(r, "10.1.0.30", pe) {
		t.Fatal("path rule and ruleset limiters use skipLocal for the own network")
	}
	r = router.markLocalPeer(newTestRequest("203.0.113.5:1", nil))
	if router.skipLocal(r, "203.0.113.5", pe) {
		t.Fatal("public visitors never skip")
	}
}

func TestIsLocalAddress(t *testing.T) {
	cases := map[string][2]bool{ // addr -> {plain, withVPN}
		"127.0.0.1": {true, true}, "10.255.255.255": {true, true}, "172.15.0.1": {false, false}, "172.31.255.255": {true, true},
		"192.168.0.1": {true, true}, "169.254.1.1": {true, true}, "100.64.0.1": {false, true}, "100.127.255.255": {false, true},
		"100.63.255.255": {false, false}, "8.8.8.8": {false, false}, "::1": {true, true}, "fc00::1": {true, true}, "fe80::1": {true, true},
		"2001:db8::1": {false, false}, "::ffff:10.0.0.1": {true, true},
	}
	for s, want := range cases {
		a := netip.MustParseAddr(s)
		if IsLocalAddress(a, false) != want[0] || IsLocalAddress(a, true) != want[1] {
			t.Errorf("%s: got %v/%v want %v", s, IsLocalAddress(a, false), IsLocalAddress(a, true), want)
		}
	}
}

var _ = http.StatusOK
