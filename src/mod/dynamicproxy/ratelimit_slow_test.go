package dynamicproxy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/TheTractorHacker/dunree/mod/abuse"
)

func slowSite(rate, burst int64) *ProxyEndpoint {
	return &ProxyEndpoint{RootOrMatchingDomain: "app.example.com", RequireRateLimit: true, RateLimit: rate, RateLimitBurst: burst, RateLimitMode: RateLimitModeSlow}
}

func TestSlowModeHoldsInsteadOfRefusing(t *testing.T) {
	router := newTestRateLimitRouter(t, false)
	pe := slowSite(20, 1)
	start := time.Now()
	for i := 0; i < 5; i++ {
		w := httptest.NewRecorder()
		if err := router.handleRateLimit(w, newTestRequest("198.51.100.7:1234", nil), pe); err != nil {
			t.Fatalf("request %d refused: %v", i, err)
		}
	}
	//4 requests over a burst of 1 at 20/s take about 200 ms
	if d := time.Since(start); d < 150*time.Millisecond {
		t.Errorf("requests were not slowed: %v", d)
	}
	if n := router.rateLimitCounter.waiting.Load(); n != 0 {
		t.Errorf("waiting = %d after all requests ended", n)
	}
}

func TestSlowModeRefusesWhatWouldWaitTooLong(t *testing.T) {
	var tb RequestCountPerIpTable
	now := time.Unix(1000, 0)
	tb.now = func() time.Time { return now }
	q := rateRequest{rate: 1, burst: 1, slow: true}
	held := 0
	for i := 0; i < 30; i++ {
		wait, ok := tb.take("s", "ip", q)
		if !ok {
			break
		}
		if wait > rateSlowMaxWait {
			t.Fatalf("held for %v", wait)
		}
		if wait > 0 {
			held++
		}
	}
	if held != int(rateSlowMaxWait/time.Second) {
		t.Errorf("held %d requests", held)
	}
	q.dryRun = true
	if wait, ok := tb.take("s", "other", q); !ok || wait != 0 {
		t.Errorf("dry run must not hold: %v %v", wait, ok)
	}
	if wait, ok := tb.take("s", "other", q); ok || wait != 0 {
		t.Errorf("dry run over the limit: %v %v", wait, ok)
	}
}

func TestSlowModeVisitorLeaves(t *testing.T) {
	router := newTestRateLimitRouter(t, false)
	pe := slowSite(1, 1)
	router.handleRateLimit(httptest.NewRecorder(), newTestRequest("198.51.100.7:1234", nil), pe)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w := httptest.NewRecorder()
	err := router.handleRateLimit(w, newTestRequest("198.51.100.7:1234", nil).WithContext(ctx), pe)
	if !errors.Is(err, errRateAbandoned) {
		t.Fatalf("got %v", err)
	}
	if n := router.rateLimitCounter.waiting.Load(); n != 0 {
		t.Errorf("waiting = %d", n)
	}
}

func signInRequest(path, cookie string) *http.Request {
	r := newTestRequest("198.51.100.7:1234", nil)
	r.URL.Path = path
	if cookie != "" {
		r.Header.Set("Cookie", cookie)
	}
	return r
}

func TestSignInTrust(t *testing.T) {
	router := newTestRateLimitRouter(t, false)
	pe := slowSite(1, 1)
	pe.RateLimitMode = ""
	pe.RateLimitTrustPaths = []string{"/api/users/me", "/dav/"}
	answer := func(r *http.Request, status int) { router.watchSignIn(r, pe)(status) }
	trusted := func() bool { return router.signedInVisitor(pe, "198.51.100.7") }

	//nothing but an accepted sign-in on a listed path earns trust
	answer(signInRequest("/", "session=x"), 200)
	answer(signInRequest("/api/users/me-public", "session=x"), 200)
	answer(signInRequest("/api/users/me", ""), 200)
	answer(signInRequest("/api/users/me", "session=x"), 401)
	answer(signInRequest("/api/users/me", "session=x"), 302)
	answer(signInRequest("/dav/../public", "session=x"), 200)
	if trusted() {
		t.Fatal("trusted without an accepted sign-in")
	}
	answer(signInRequest("/dav/files", "session=x"), 207)
	if !trusted() {
		t.Fatal("not trusted after an accepted sign-in")
	}
	//ten times the burst
	ok := 0
	for i := 0; i < 20; i++ {
		if router.handleRateLimit(httptest.NewRecorder(), newTestRequest("198.51.100.7:1234", nil), pe) == nil {
			ok++
		}
	}
	if ok < RateTrustFactor || ok > RateTrustFactor+1 {
		t.Errorf("a trusted visitor got %d requests through", ok)
	}
	if !router.banExcused(abuse.KindRateLimited, pe, "198.51.100.7") || !router.banExcused(abuse.KindNotFound, pe, "198.51.100.7") {
		t.Error("a trusted visitor's refusals count toward a ban")
	}
	for _, k := range []abuse.Kind{abuse.KindUnauthorized, abuse.KindWAF, abuse.KindExploit, abuse.KindLoginFail} {
		if router.banExcused(k, pe, "198.51.100.7") {
			t.Errorf("%s must still count", k)
		}
	}
	if router.banExcused(abuse.KindRateLimited, &ProxyEndpoint{RootOrMatchingDomain: "other.example.com", RequireRateLimit: true, RateLimitTrustPaths: pe.RateLimitTrustPaths}, "198.51.100.7") {
		t.Error("trust must not cross sites")
	}
	//changing the sign-in paths ends trust earned under the old ones
	for _, paths := range [][]string{nil, {"/other"}} {
		changed := &ProxyEndpoint{RootOrMatchingDomain: pe.RootOrMatchingDomain, RequireRateLimit: true, RateLimitTrustPaths: paths}
		if router.banExcused(abuse.KindNotFound, changed, "198.51.100.7") {
			t.Errorf("still excused with paths %v", paths)
		}
	}
	for i := 0; i < rateTrustFailLimit; i++ {
		answer(signInRequest("/x", "session=x"), 401)
	}
	if trusted() {
		t.Error("still trusted after repeated refused sign-ins")
	}
}

func TestSignInPathsAreChecked(t *testing.T) {
	for _, bad := range []string{"/", "api", "/a b", "/a*", "/a/../b", "/a?x"} {
		if _, err := NormalizeRateTrustPaths([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	got, err := NormalizeRateTrustPaths([]string{" /api/x ", "", "/api/x"})
	if err != nil || len(got) != 1 {
		t.Errorf("got %v %v", got, err)
	}
}

func TestShareLinksEarnNoTrust(t *testing.T) {
	router := newTestRateLimitRouter(t, false)
	pe := slowSite(1, 1)
	pe.RateLimitTrustPaths = []string{"/api/assets", "/remote.php/dav/"}
	for _, target := range []string{"/api/assets/1?key=abc", "/api/assets/1?slug=abc", "/remote.php/dav/public-calendars/abc"} {
		r := httptest.NewRequest(http.MethodGet, "https://app.example.com"+target, nil)
		r.RemoteAddr = "198.51.100.7:1234"
		r.Header.Set("Cookie", "a=1")
		router.watchSignIn(r, pe)(200)
		if router.signedInVisitor(pe, "198.51.100.7") {
			t.Fatalf("%s earned trust", target)
		}
	}
}

func TestHoldQueueIsShared(t *testing.T) {
	var tb RequestCountPerIpTable
	n := 0
	for i := 0; i < rateSlowMaxPerClient+10; i++ {
		if tb.hold("a", "2001:db8::"+strconv.Itoa(i+1)) {
			n++
		}
	}
	if n != rateSlowMaxPerClient {
		t.Errorf("one /64 holds %d places", n)
	}
	for i := 0; i < rateSlowMaxPerSite; i++ {
		tb.hold("a", "2001:db8:"+strconv.Itoa(i+1)+"::1")
	}
	if tb.held["a"] != rateSlowMaxPerSite || !tb.hold("b", "198.51.100.7") {
		t.Errorf("one site holds %d places or blocks another", tb.held["a"])
	}
	tb.done("b", "198.51.100.7")
	if len(tb.held) == 0 || tb.held["b"] != 0 {
		t.Errorf("counters not released: %d", tb.held["b"])
	}
}
