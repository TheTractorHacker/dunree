package dynamicproxy

import "testing"

func TestOwnPublicAddressSkipsOnlyWhenAsked(t *testing.T) {
	router := newTestRateLimitRouter(t, false)
	router.localRate.ownPublic = func() string { return "203.0.113.7" }
	r := newTestRequest("203.0.113.7:1234", nil)
	router.SetLocalRateSkip(LocalRateSkip{Enabled: true})
	if router.localVisitor(r, "203.0.113.7", &ProxyEndpoint{}) {
		t.Error("the public address skipped without being asked")
	}
	router.SetLocalRateSkip(LocalRateSkip{Enabled: true, PublicIP: true})
	if !router.localVisitor(r, "203.0.113.7", &ProxyEndpoint{}) {
		t.Error("the own public address was still limited")
	}
	if router.localVisitor(newTestRequest("203.0.113.8:1234", nil), "203.0.113.8", &ProxyEndpoint{}) {
		t.Error("a stranger skipped")
	}
	router.localRate.ownPublic = func() string { return "127.0.0.1" }
	if router.ownPublicAddress(cgnatPrefix.Addr()) {
		t.Error("an address that was not looked up matched")
	}
}
