package dynamicproxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func exemptEP(ex *RateLimitExempt) *ProxyEndpoint {
	n, err := NormalizeRateLimitExempt(ex, time.Now())
	if err != nil {
		panic(err)
	}
	return &ProxyEndpoint{RootOrMatchingDomain: "nb.example.com", RequireRateLimit: true, RateLimit: 2, RateLimitExempt: n}
}

// hammer sends n requests and returns how many were refused
func hammer(router *Router, pe *ProxyEndpoint, mk func() *http.Request, n int) int {
	refused := 0
	for i := 0; i < n; i++ {
		if router.handleRateLimit(httptest.NewRecorder(), mk(), pe) != nil {
			refused++
		}
	}
	return refused
}

func TestExempt_CIDRMatching(t *testing.T) {
	router := newTestRateLimitRouter(t, false)
	pe := exemptEP(&RateLimitExempt{Entries: []RateLimitExemptEntry{
		{Network: "198.51.100.7"}, {Network: "203.0.113.0/24"}, {Network: "2001:db8:1::/64"}, {Network: "::ffff:192.0.2.9"},
	}})
	cases := []struct {
		remote string
		exempt bool
	}{
		{"198.51.100.7:1", true}, {"198.51.100.8:1", false},
		{"203.0.113.250:1", true}, {"203.0.114.1:1", false},
		{"[2001:db8:1::abcd]:1", true}, {"[2001:db8:2::1]:1", false},
		{"192.0.2.9:1", true}, //the v4-mapped entry matches the plain IPv4 address the limiter sees
		{"192.0.2.10:1", false},
	}
	for _, c := range cases {
		got := hammer(router, pe, func() *http.Request { return newTestRequest(c.remote, nil) }, 20)
		if c.exempt && got != 0 {
			t.Errorf("%s should be exempt, %d refused", c.remote, got)
		}
		if !c.exempt && got == 0 {
			t.Errorf("%s must still be limited", c.remote)
		}
	}
}

func TestExempt_V4MappedRemoteAddress(t *testing.T) {
	router := newTestRateLimitRouter(t, false)
	pe := exemptEP(&RateLimitExempt{Entries: []RateLimitExemptEntry{{Network: "198.51.100.0/24"}}})
	if n := hammer(router, pe, func() *http.Request { return newTestRequest("[::ffff:198.51.100.77]:1", nil) }, 20); n != 0 {
		t.Fatalf("a v4-mapped client address must match the IPv4 range, %d refused", n)
	}
}

func TestExempt_SpoofedForwardedHeaderCannotExempt(t *testing.T) {
	//Untrusted peer sends X-Forwarded-For: an exempt address. Headers are only believed from trusted proxies.
	for _, trust := range []bool{false, true} {
		router := newTestRateLimitRouter(t, trust, "104.16.0.0/13")
		pe := exemptEP(&RateLimitExempt{Entries: []RateLimitExemptEntry{{Network: "198.51.100.7"}}})
		mk := func() *http.Request {
			return newTestRequest("203.0.113.5:1", map[string]string{"X-Forwarded-For": "198.51.100.7", "X-Real-Ip": "198.51.100.7", "CF-Connecting-IP": "198.51.100.7"})
		}
		if n := hammer(router, pe, mk, 20); n == 0 {
			t.Fatalf("trust=%v: a spoofed forwarded header granted an exemption", trust)
		}
	}
	//A trusted proxy that really forwards the exempt address does get it
	router := newTestRateLimitRouter(t, true, "104.16.0.0/13")
	pe := exemptEP(&RateLimitExempt{Entries: []RateLimitExemptEntry{{Network: "198.51.100.7"}}})
	if n := hammer(router, pe, func() *http.Request {
		return newTestRequest("104.16.5.1:443", map[string]string{"CF-Connecting-IP": "198.51.100.7"})
	}, 20); n != 0 {
		t.Fatalf("a trusted proxy forwarding the exempt address should be exempt, %d refused", n)
	}
}

func TestExempt_Expiry(t *testing.T) {
	router := newTestRateLimitRouter(t, false)
	now := time.Now()
	pe := &ProxyEndpoint{RootOrMatchingDomain: "x", RequireRateLimit: true, RateLimit: 2, RateLimitExempt: &RateLimitExempt{
		Entries: []RateLimitExemptEntry{{Network: "198.51.100.7", Expires: now.Add(time.Hour).Unix()}, {Network: "198.51.100.8", Expires: now.Add(-time.Second).Unix()}},
	}}
	if n := hammer(router, pe, func() *http.Request { return newTestRequest("198.51.100.7:1", nil) }, 20); n != 0 {
		t.Fatal("a live temporary exemption must work")
	}
	if n := hammer(router, pe, func() *http.Request { return newTestRequest("198.51.100.8:1", nil) }, 20); n == 0 {
		t.Fatal("an expired exemption must not work (even if still stored)")
	}
	n, err := NormalizeRateLimitExempt(pe.RateLimitExempt, now)
	if err != nil || len(n.Entries) != 1 {
		t.Fatalf("normalize must drop the expired entry: %v %+v", err, n)
	}
}

func TestExempt_Bounds(t *testing.T) {
	var es []RateLimitExemptEntry
	for i := 0; i < RateExemptMaxEntries; i++ {
		es = append(es, RateLimitExemptEntry{Network: fmt.Sprintf("10.%d.%d.1", i/256, i%256)})
	}
	if _, err := NormalizeRateLimitExempt(&RateLimitExempt{Entries: es}, time.Now()); err != nil {
		t.Fatalf("exactly the maximum must be accepted: %v", err)
	}
	es = append(es, RateLimitExemptEntry{Network: "10.9.9.9"})
	if _, err := NormalizeRateLimitExempt(&RateLimitExempt{Entries: es}, time.Now()); err == nil {
		t.Fatal("one more than the maximum must be refused")
	}
	var ps []string
	for i := 0; i <= RateExemptMaxPaths; i++ {
		ps = append(ps, fmt.Sprintf("/p%d", i))
	}
	if _, err := NormalizeRateLimitExempt(&RateLimitExempt{Paths: ps}, time.Now()); err == nil {
		t.Fatal("too many paths must be refused")
	}
	for _, bad := range []string{"", "nope", "0.0.0.0/0", "::/0", "10.0.0.0/7", "2001:db8::/31", "1.2.3.4/33", "fe80::1%eth0", "1.2.3.4 "} {
		if bad == "1.2.3.4 " {
			continue //trimmed, valid
		}
		if _, err := NormalizeRateLimitExempt(&RateLimitExempt{Entries: []RateLimitExemptEntry{{Network: bad}}}, time.Now()); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
	for _, bad := range []string{"api", "/a/../b", "/a b", "/a?x=1", "/" + strings.Repeat("a", 300)} {
		if _, err := NormalizeRateLimitExempt(&RateLimitExempt{Paths: []string{bad}}, time.Now()); err == nil {
			t.Errorf("path %q must be refused", bad)
		}
	}
	n, _ := NormalizeRateLimitExempt(&RateLimitExempt{Entries: []RateLimitExemptEntry{{Network: "203.0.113.77/24"}, {Network: "203.0.113.0/24"}}}, time.Now())
	if len(n.Entries) != 1 || n.Entries[0].Network != "203.0.113.0/24" {
		t.Fatalf("ranges must be canonical and de-duplicated: %+v", n)
	}
}

func TestExempt_PathPrefixAndGRPC(t *testing.T) {
	router := newTestRateLimitRouter(t, false)
	pe := exemptEP(&RateLimitExempt{Paths: []string{"/management.ManagementService/", "/signalexchange.SignalExchange/", "/relay"}})
	do := func(path string) int {
		return hammer(router, pe, func() *http.Request {
			r := newTestRequest("203.0.113.5:1", nil)
			r.URL.Path = path
			return r
		}, 20)
	}
	for _, p := range []string{"/management.ManagementService/Login", "/signalexchange.SignalExchange/ConnectStream", "/relay", "/relay/x"} {
		if n := do(p); n != 0 {
			t.Errorf("%s should skip the limit, %d refused", p, n)
		}
	}
	for _, p := range []string{"/", "/api/users", "/management.ManagementServiceX", "/x/relay", "/relay/../admin", "/relay/.."} {
		if n := do(p); n == 0 {
			t.Errorf("%s must still be limited", p)
		}
	}
}

func TestExempt_StreamSkipIsOptIn(t *testing.T) {
	router := newTestRateLimitRouter(t, false)
	ws := func() *http.Request {
		return newTestRequest("203.0.113.5:1", map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"})
	}
	grpc := func() *http.Request {
		return newTestRequest("203.0.113.5:1", map[string]string{"Content-Type": "application/grpc+proto"})
	}
	off := exemptEP(&RateLimitExempt{Paths: []string{"/x"}})
	if hammer(router, off, ws, 20) == 0 || hammer(router, off, grpc, 20) == 0 {
		t.Fatal("without the stream option websockets and gRPC are limited")
	}
	on := exemptEP(&RateLimitExempt{SkipStreams: true})
	if hammer(router, on, ws, 20) != 0 || hammer(router, on, grpc, 20) != 0 {
		t.Fatal("with the stream option websockets and gRPC skip the limit")
	}
	plain := func() *http.Request { return newTestRequest("203.0.113.5:1", nil) }
	if hammer(router, on, plain, 20) == 0 {
		t.Fatal("a plain request is still limited")
	}
}

func TestExempt_SecretHeader(t *testing.T) {
	router := newTestRateLimitRouter(t, false)
	sec := NewRateExemptSecret()
	if len(sec) != 64 || sec == NewRateExemptSecret() {
		t.Fatal("secret must be 64 hex characters and random")
	}
	pe := exemptEP(&RateLimitExempt{Secret: sec})
	with := func(v string) func() *http.Request {
		return func() *http.Request { return newTestRequest("203.0.113.5:1", map[string]string{RateExemptHeader: v}) }
	}
	if hammer(router, pe, with(sec), 20) != 0 {
		t.Fatal("the right secret must skip the limit")
	}
	last := "0"
	if sec[63] == '0' {
		last = "1"
	}
	if hammer(router, pe, with(sec[:63]+last), 20) == 0 || hammer(router, pe, with(""), 20) == 0 || hammer(router, pe, with("guess"), 20) == 0 {
		t.Fatal("a wrong secret must not skip the limit")
	}
	r := newTestRequest("203.0.113.5:1", map[string]string{RateExemptHeader: sec})
	router.handleRateLimit(httptest.NewRecorder(), r, pe)
	if r.Header.Get(RateExemptHeader) != "" {
		t.Fatal("the upstream must not receive the secret")
	}
}

func TestExempt_AnalyticsCounters(t *testing.T) {
	router := newTestRateLimitRouter(t, false)
	pe := exemptEP(&RateLimitExempt{Entries: []RateLimitExemptEntry{{Network: "198.51.100.7"}}})
	hammer(router, pe, func() *http.Request { return newTestRequest("198.51.100.7:1", nil) }, 30)
	hammer(router, pe, func() *http.Request { return newTestRequest("203.0.113.9:1", nil) }, 10)
	if got := router.RateLimitExemptCount("nb.example.com"); got != 30 {
		t.Fatalf("exempt counter %d, want 30", got)
	}
	ref := router.RateLimitRefusedVisitors("nb.example.com")
	if len(ref) != 1 || ref[0].IP != "203.0.113.9" || ref[0].Count != 8 {
		t.Fatalf("only the limited visitor is in the refused list: %+v", ref)
	}
	//an exempt visitor never gets a bucket, so it is not in the burst numbers
	if router.rateLimitCounter.Has("nb.example.com", "198.51.100.7") {
		t.Fatal("an exempt visitor must not be tracked by the limiter")
	}
}

func TestRefusedVisitors_Bounded(t *testing.T) {
	l, now := newTestLimiter()
	for i := 0; i < burstMaxRefused+80; i++ {
		ip := fmt.Sprintf("10.1.%d.%d", i/256, i%256)
		l.AllowObserved("h", ip, 1, 1, false)
		l.AllowObserved("h", ip, 1, 1, false) //refused
		*now = now.Add(time.Millisecond)
	}
	if n := len(l.RefusedVisitors("h")); n != burstMaxRefused {
		t.Fatalf("refused list must stay at %d, got %d", burstMaxRefused, n)
	}
	*now = now.Add(25 * time.Hour)
	if n := len(l.RefusedVisitors("h")); n != 0 {
		t.Fatalf("visitors refused more than 24 hours ago must be gone, got %d", n)
	}
}

func TestExempt_PersistenceAndClusterSnapshot(t *testing.T) {
	pe := exemptEP(&RateLimitExempt{Entries: []RateLimitExemptEntry{{Network: "198.51.100.0/24", Note: "phone", Expires: time.Now().Add(time.Hour).Unix()}},
		Paths: []string{"/relay"}, SkipStreams: true, Secret: NewRateExemptSecret()})
	js, err := json.Marshal(pe) //what is saved to the rule file and what the cluster snapshot carries
	if err != nil {
		t.Fatal(err)
	}
	var back ProxyEndpoint
	if err := json.Unmarshal(js, &back); err != nil {
		t.Fatal(err)
	}
	if back.RateLimitExempt == nil || len(back.RateLimitExempt.Entries) != 1 || back.RateLimitExempt.Entries[0].Note != "phone" ||
		back.RateLimitExempt.Paths[0] != "/relay" || !back.RateLimitExempt.SkipStreams || back.RateLimitExempt.Secret != pe.RateLimitExempt.Secret {
		t.Fatalf("the list did not survive a save and load: %s", js)
	}
	cp := CopyEndpoint(pe)
	if cp.RateLimitExempt == nil || len(cp.RateLimitExempt.Entries) != 1 {
		t.Fatal("CopyEndpoint lost the list")
	}
	if strings.Contains(string(rawJSON(&ProxyEndpoint{})), "RateLimitExempt") {
		t.Fatal("an empty list must not be written")
	}
}

func rawJSON(v interface{}) []byte { b, _ := json.Marshal(v); return b }

func TestExempt_DryRunStillSkips(t *testing.T) {
	router := newTestRateLimitRouter(t, false)
	pe := exemptEP(&RateLimitExempt{Entries: []RateLimitExemptEntry{{Network: "198.51.100.7"}}})
	pe.RateLimitDryRun = true
	hammer(router, pe, func() *http.Request { return newTestRequest("198.51.100.7:1", nil) }, 20)
	hammer(router, pe, func() *http.Request { return newTestRequest("203.0.113.9:1", nil) }, 20)
	a := router.RateLimitBurstAnalyticsForTest("nb.example.com", pe)
	if a.Exempt != 20 {
		t.Fatalf("exempt %d, want 20", a.Exempt)
	}
	if a.DaySummary.WouldBe == 0 && a.HourSummary.WouldBe == 0 {
		// slots close later; the refused list is the immediate proof
		if r := router.RateLimitRefusedVisitors("nb.example.com"); len(r) != 1 || !r[0].Dry {
			t.Fatalf("dry run visitor must show as would-be refused: %+v", r)
		}
	}
}

func TestExempt_TemplateAndBulk(t *testing.T) {
	preset := map[string]*RuleTemplate{}
	for _, p := range AppPresets() {
		preset[p.Name] = p
	}
	nb := preset["NetBird and streaming apps"]
	if nb == nil || nb.RateLimitExempt == nil || !nb.RateLimitExempt.SkipStreams || len(nb.RateLimitExempt.Paths) < 3 {
		t.Fatalf("the NetBird preset is missing or has no exemptions: %+v", nb)
	}
	ep := presetTestRule()
	if _, err := ApplyRuleTemplate(ep, nb); err != nil {
		t.Fatal(err)
	}
	if !ep.RequireRateLimit || ep.RateLimitExempt == nil || !ep.RateLimitExempt.SkipStreams {
		t.Fatalf("applying the preset must set the limit and the exemptions: %+v", ep.RateLimitExempt)
	}
	bad := &RuleTemplate{Name: "x", RateLimitExempt: &RateLimitExempt{Entries: []RateLimitExemptEntry{{Network: "1.2.3.4"}}}}
	if bad.Validate() == nil {
		t.Fatal("a template must not carry single visitors")
	}
	m, err := MergeRateLimitExempt(&RateLimitExempt{Paths: []string{"/a"}}, &RateLimitExempt{Paths: []string{"/b"}, SkipStreams: true}, time.Now())
	if err != nil || len(m.Paths) != 2 || !m.SkipStreams {
		t.Fatalf("merge: %v %+v", err, m)
	}
}

// The limiter's hot path for a site with no exemption list must not get slower.
func BenchmarkHandleRateLimit_NoExemptions(b *testing.B) {
	router := newTestRateLimitRouter(b, false)
	pe := &ProxyEndpoint{RootOrMatchingDomain: "b", RequireRateLimit: true, RateLimit: 1 << 30}
	r := newTestRequest("203.0.113.5:1", nil)
	w := httptest.NewRecorder()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		router.handleRateLimit(w, r, pe)
	}
}

func BenchmarkHandleRateLimit_WithExemptionsNotMatching(b *testing.B) {
	router := newTestRateLimitRouter(b, false)
	pe := exemptEP(&RateLimitExempt{Entries: []RateLimitExemptEntry{{Network: "198.51.100.7"}, {Network: "10.0.0.0/8"}}, Paths: []string{"/relay"}, SkipStreams: true})
	pe.RateLimit = 1 << 30
	r := newTestRequest("203.0.113.5:1", nil)
	w := httptest.NewRecorder()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		router.handleRateLimit(w, r, pe)
	}
}

// RateLimitBurstAnalyticsForTest answers the burst analytics for a rule that is not in the router (tests)
func (router *Router) RateLimitBurstAnalyticsForTest(host string, ep *ProxyEndpoint) BurstAnalytics {
	router.rateLimitCounter.burstRoll()
	return router.rateLimitCounter.BurstAnalyticsFor(host, ep.RateLimit, ep.RateLimitBurst, ep.RateLimitDryRun)
}
