package dynamicproxy

import (
	"errors"
	"fmt"
	"github.com/TheTractorHacker/dunree/mod/abuse"
	"github.com/TheTractorHacker/dunree/mod/errorpages"
	"github.com/TheTractorHacker/dunree/mod/metrics"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

/*
	Token bucket rate limiter

	Buckets are keyed by "<endpoint>|<client ip>" so traffic to one proxy
	endpoint can never consume another endpoint's budget. Each bucket refills
	continuously at `rate` tokens / second and holds at most `burst` tokens
	(burst defaults to rate, which keeps the old "N requests per second"
	meaning). Idle buckets are swept so memory stays bounded.
*/

const (
	rateLimitMaxBuckets    = 200000 //Hard cap on tracked (endpoint, ip) pairs
	rateLimitSweepInterval = 10 * time.Second
	burstPersistEvery      = 6 //write the burst analytics to the database every minute

	//"Slow down" mode: a request over the limit waits for its turn instead of being refused
	RateLimitModeSlow    = "slow"
	rateSlowMaxWait      = 10 * time.Second //a longer wait would look like a hang: refuse instead
	rateSlowMaxPerClient = 200              //requests of one visitor held at the same time
	rateSlowMaxPerSite   = 1000             //one site cannot fill the queue of the others
	rateSlowMaxWaiting   = 4000             //requests held by the whole proxy
)

type tokenBucket struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
	rate   float64
	burst  float64

	waiting int //requests of this client being held in "slow down" mode (tokens is negative by about that many)

	//Lifetime request counters of this bucket, updated under mu (no extra lock or lookup on the request path).
	//Read by the Status page "Tune" sampler through ClientCounters.
	allowed uint64
	denied  uint64

	//Burst analytics (ratelimit_burst.go), only for host level limits. Updated under mu.
	site       *siteBurst
	half       int64  //half second being counted (unix nanoseconds / 500 ms)
	prevCount  uint32 //requests of this client in the half second before
	curCount   uint32 //requests of this client in the current half second
	slot       int64  //10 second slot being collected
	slotPeak   uint32 //most requests in one second of completed seconds of this slot
	slotReqs   uint32
	deniedSlot int64 //slot in which this client was last counted as refused
}

// observe counts one request of the client (mu held). The busiest second is measured on a sliding window of two
// half seconds, so a page load that straddles a second boundary is not split in two.
func (b *tokenBucket) observe(now time.Time) {
	slot := now.Unix() / burstSlotSec
	if b.slot != slot {
		b.finishSlot()
		b.slot = slot
	}
	half := now.UnixNano() / int64(500*time.Millisecond)
	if b.half != half {
		if half == b.half+1 {
			b.prevCount = b.curCount
		} else {
			b.prevCount = 0
		}
		b.curCount, b.half = 0, half
	}
	b.curCount++
	b.slotReqs++
	if w := b.prevCount + b.curCount; w > b.slotPeak {
		b.slotPeak = w
	}
}

// finishSlot hands the client's numbers of the slot to the site aggregator (mu held)
func (b *tokenBucket) finishSlot() {
	if b.site != nil && b.slotReqs > 0 {
		b.site.client(b.slot, b.slotPeak, b.slotReqs)
	}
	b.slotPeak, b.slotReqs = 0, 0
}

// RequestCountPerIpTable is a set of token buckets keyed by endpoint + client IP.
// The zero value is ready to use.
type RequestCountPerIpTable struct {
	table sync.Map //string -> *tokenBucket
	size  atomic.Int64
	now   func() time.Time //Test seam, nil means time.Now
	burst burstSet         //burst analytics of the host level limits (ratelimit_burst.go)

	waiting atomic.Int64 //requests held in "slow down" mode, all sites together
	holdMu  sync.Mutex
	held    map[string]int //the same per site and per site and client network
}

func (t *RequestCountPerIpTable) clock() time.Time {
	if t.now != nil {
		return t.now()
	}
	return time.Now()
}

func bucketKey(endpointID string, ip string) string {
	return endpointID + "|" + ip
}

// Allow consumes one token from the (endpoint, ip) bucket. It returns false
// when the bucket is empty. burst <= 0 means burst = rate.
func (t *RequestCountPerIpTable) Allow(endpointID string, ip string, rate int64, burst int64) bool {
	_, ok := t.take(endpointID, ip, rateRequest{rate: rate, burst: burst})
	return ok
}

// AllowObserved is Allow for the host level limit of a site: it also feeds the burst analytics
func (t *RequestCountPerIpTable) AllowObserved(endpointID string, ip string, rate int64, burst int64, dryRun bool) bool {
	_, ok := t.take(endpointID, ip, rateRequest{rate: rate, burst: burst, observe: true, dryRun: dryRun})
	return ok
}

// rateRequest is one request asking the limiter for a token
type rateRequest struct {
	rate, burst int64 //the site's limit
	factor      int64 //raises the limit of this visitor (signed in), 0 or 1 = as the site
	observe     bool  //feed the burst analytics of the site
	dryRun      bool
	slow        bool //hold the request until a token is there, instead of refusing it
}

// holdKeys names the counters of a held request. An IPv6 client is its /64: one subscriber has that many addresses.
func holdKeys(endpointID, ip string) (site, client string) {
	if a, err := netip.ParseAddr(ip); err == nil && a.Is6() && !a.Is4In6() {
		if p, err := a.WithZone("").Prefix(64); err == nil {
			ip = p.String()
		}
	}
	return endpointID, endpointID + "|" + ip
}

// hold reserves a place in the queue. One visitor, and one site, can only take a part of it.
func (t *RequestCountPerIpTable) hold(endpointID, ip string) bool {
	site, client := holdKeys(endpointID, ip)
	t.holdMu.Lock()
	defer t.holdMu.Unlock()
	if t.waiting.Load() >= rateSlowMaxWaiting || t.held[site] >= rateSlowMaxPerSite || t.held[client] >= rateSlowMaxPerClient {
		return false
	}
	if t.held == nil {
		t.held = map[string]int{}
	}
	t.held[site]++
	t.held[client]++
	t.waiting.Add(1)
	return true
}

// done ends the wait of a held request. The token stays spent also when the visitor went away:
// giving it back would let cancelled requests be booked again into one late moment.
func (t *RequestCountPerIpTable) done(endpointID string, ip string) {
	site, client := holdKeys(endpointID, ip)
	t.holdMu.Lock()
	for _, k := range []string{site, client} {
		if t.held[k]--; t.held[k] <= 0 {
			delete(t.held, k)
		}
	}
	t.waiting.Add(-1)
	t.holdMu.Unlock()
	if v, ok := t.table.Load(bucketKey(endpointID, ip)); ok {
		b := v.(*tokenBucket)
		b.mu.Lock()
		if b.waiting > 0 {
			b.waiting--
		}
		b.mu.Unlock()
	}
}

// take consumes one token. wait > 0 (slow mode only) means: hold the request that long, then call done.
func (t *RequestCountPerIpTable) take(endpointID string, ip string, q rateRequest) (wait time.Duration, ok bool) {
	rate, burst, observe, dryRun := q.rate, q.burst, q.observe, q.dryRun
	if rate <= 0 {
		//Misconfigured limit (the API rejects this). Keep the historic
		//behaviour of blocking everything
		return 0, false
	}
	if burst <= 0 {
		burst = rate
	}
	now := t.clock()
	key := bucketKey(endpointID, ip)
	var site *siteBurst
	if observe {
		if site = t.burst.site(endpointID); site != nil {
			site.setLimit(rate, burst, dryRun)
		}
	}

	//The analytics above show the site's own limit; this visitor's bucket may get more
	if q.factor > 1 {
		rate, burst = rate*q.factor, burst*q.factor
	}

	v, found := t.table.Load(key)
	if !found {
		if t.size.Load() >= rateLimitMaxBuckets {
			t.Sweep()
			if t.size.Load() >= rateLimitMaxBuckets {
				//Still full of active buckets. Fall back to one shared
				//overflow bucket per endpoint instead of growing without bound
				key = bucketKey(endpointID, "*overflow*")
				site = nil //one bucket for many clients: no per client numbers
			}
		}
		nb := &tokenBucket{tokens: float64(burst), last: now, rate: float64(rate), burst: float64(burst)}
		actual, loaded := t.table.LoadOrStore(key, nb)
		if !loaded {
			t.size.Add(1)
		}
		v = actual
	}

	b := v.(*tokenBucket)
	b.mu.Lock()
	defer b.mu.Unlock()
	//Pick up config changes
	b.rate, b.burst = float64(rate), float64(burst)
	sec := now.Unix()
	if site != nil {
		b.site = site
		b.observe(now)
	}
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens += elapsed * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		b.allowed++
		return 0, true
	}
	//Slow mode: book the next free token and tell the caller how long until it is there.
	//The overflow bucket is shared by strangers, nobody queues on it.
	if q.slow && !dryRun && key == bucketKey(endpointID, ip) {
		wait = time.Duration((1 - b.tokens) / b.rate * float64(time.Second))
		if wait <= rateSlowMaxWait && t.hold(endpointID, ip) {
			b.tokens--
			b.waiting++
			b.allowed++
			return wait, true
		}
	}
	b.denied++
	if site != nil {
		slot := sec / burstSlotSec
		site.deny(slot, dryRun, b.deniedSlot != slot, ip, sec)
		b.deniedSlot = slot
	}
	return 0, false
}

// ClientCounters calls visit for every tracked client bucket of the given endpoints (rule root / matching
// domain names) with the lifetime allowed and denied request counts of that bucket. A bucket that was swept
// while idle starts again from 0, so callers must treat a count that went down as a restart.
func (t *RequestCountPerIpTable) ClientCounters(endpoints map[string]bool, visit func(endpoint, ip string, allowed, denied uint64)) {
	t.table.Range(func(key, value interface{}) bool {
		k := key.(string)
		i := strings.IndexByte(k, '|')
		if i < 0 || !endpoints[k[:i]] {
			return true
		}
		b := value.(*tokenBucket)
		b.mu.Lock()
		a, d := b.allowed, b.denied
		b.mu.Unlock()
		visit(k[:i], k[i+1:], a, d)
		return true
	})
}

// RateLimitClientCounters exposes the per client counters of the host level rate limiter
func (router *Router) RateLimitClientCounters(endpoints map[string]bool, visit func(endpoint, ip string, allowed, denied uint64)) {
	router.rateLimitCounter.ClientCounters(endpoints, visit)
}

// Sweep removes buckets that have been idle long enough to be full again
// (a full bucket is indistinguishable from a brand new one)
func (t *RequestCountPerIpTable) Sweep() {
	now := t.clock()
	t.table.Range(func(key, value interface{}) bool {
		b := value.(*tokenBucket)
		b.mu.Lock()
		refill := time.Duration(b.burst / b.rate * float64(time.Second))
		if refill < time.Second {
			refill = time.Second
		}
		idle := b.waiting == 0 && now.Sub(b.last) >= refill
		if idle && b.site != nil && b.slotReqs > 0 {
			if b.slot >= now.Unix()/burstSlotSec {
				idle = false //its slot is still open: keep the bucket so the visitor is not counted twice
			} else {
				b.finishSlot() //the idle client's last slot is not lost with the bucket
			}
		}
		b.mu.Unlock()
		if idle {
			if _, deleted := t.table.LoadAndDelete(key); deleted {
				t.size.Add(-1)
			}
		}
		return true
	})
}

// Len returns the number of tracked buckets
func (t *RequestCountPerIpTable) Len() int {
	return int(t.size.Load())
}

// Has reports whether a bucket exists for the endpoint and client IP
func (t *RequestCountPerIpTable) Has(endpointID string, ip string) bool {
	_, ok := t.table.Load(bucketKey(endpointID, ip))
	return ok
}

// Clear the table
func (t *RequestCountPerIpTable) Clear() {
	t.table.Range(func(key, value interface{}) bool {
		if _, deleted := t.table.LoadAndDelete(key); deleted {
			t.size.Add(-1)
		}
		return true
	})
}

func (h *ProxyHandler) handleRateLimitRouting(w http.ResponseWriter, r *http.Request, pe *ProxyEndpoint) error {
	err := h.Parent.handleRateLimit(w, r, pe)
	if err != nil && !errors.Is(err, errRateAbandoned) {
		h.Parent.logRequestDetail(r, false, 429, "ratelimit", r.URL.Hostname(), "", pe, h.Parent.rateLimitDetail(pe))
	}
	return err
}

// rateLimitDetail is the log line of a 429: it names the mechanism (a rate limit) and says whether such answers also
// count toward an automatic ban (they do not unless the owner switched that detector on).
func (router *Router) rateLimitDetail(pe *ProxyEndpoint) string {
	d := fmt.Sprintf("Rate limit, not a ban: limit %d req/s, burst %d.", pe.RateLimit, pe.RateLimitBurst)
	if ab := router.Option.Abuse; ab.Watches(abuse.KindRateLimited) {
		d += " Repeated 429 answers also count toward an automatic ban (" + ab.Config().ScopeLabel() + ")."
	} else {
		d += " These answers do not count toward an automatic ban."
	}
	return d
}

// errRateAbandoned: the visitor went away while the request was being held
var errRateAbandoned = errors.New("visitor left while waiting for the rate limit")

func (router *Router) handleRateLimit(w http.ResponseWriter, r *http.Request, pe *ProxyEndpoint) error {
	//Resolve the client IP using the same trusted proxy gated logic as the access
	//control check, so a header supplied address can neither break the limiter nor
	//be spoofed to escape it
	ip := router.GetClientIPForEndpoint(r, pe)
	if ip == "" {
		//Unable to resolve the client IP. Default allow passthrough
		return nil
	}

	//Visitors on the owner's own network skip the limiter when the option is on (locallimit.go)
	if router.skipLocal(r, ip, pe) {
		return nil
	}

	//Exempt visitors, paths and streams skip the limiter (ratelimit_exempt.go). An empty list costs a nil check
	if ex := pe.RateLimitExempt; ex != nil {
		if ex.match(r, ip, router.rateLimitCounter.clock()) != "" {
			router.rateLimitCounter.countExempt(pe.RootOrMatchingDomain)
			return nil
		}
	}

	//Each endpoint gets its own bucket per client IP
	q := rateRequest{rate: pe.RateLimit, burst: pe.RateLimitBurst, observe: true, dryRun: pe.RateLimitDryRun, slow: pe.RateLimitMode == RateLimitModeSlow}
	if router.signedInVisitor(pe, ip) {
		q.factor = RateTrustFactor
	}
	wait, ok := router.rateLimitCounter.take(pe.RootOrMatchingDomain, ip, q)
	if ok && wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
			router.rateLimitCounter.done(pe.RootOrMatchingDomain, ip)
		case <-r.Context().Done():
			router.rateLimitCounter.done(pe.RootOrMatchingDomain, ip)
			return errRateAbandoned
		}
		return nil
	}
	if !ok {
		if pe.RateLimitDryRun {
			//Dry run: the bucket has already counted this request as denied (shown on the Status page, Tune);
			//nothing is blocked, logged as blocked or counted as rate limited
			return nil
		}
		if !router.serveCustomErrorPage(w, r, 429, errorpages.ClassRateLimit) { //the owner's 429 page, if any (errorpages_hook.go)
			w.WriteHeader(429)
		}
		router.noteLocalRefused(ip)
		router.Option.Metrics.Event(metrics.EventRateLimited, pe.RootOrMatchingDomain, "limit")
		return errors.New("rate limit exceeded")
	}

	return nil
}

// Start the ticker routine for sweeping idle rate limit buckets
func (r *Router) startRateLimterCounterResetTicker() error {
	if r.rateLimterStop != nil {
		return errors.New("another rate limiter ticker already running")
	}
	tickerStopChan := make(chan bool)
	r.rateLimterStop = tickerStopChan

	counterResetTicker := time.NewTicker(rateLimitSweepInterval)
	go func() {
		ticks := 0
		for {
			select {
			case <-tickerStopChan:
				//the field is reset by StopProxyService (a write here raced with it)
				return
			case <-counterResetTicker.C:
				r.flushBurst(ticks%burstPersistEvery == burstPersistEvery-1) //finish the slots that ended before idle buckets are swept
				r.rateLimitCounter.Sweep()
				r.rateTrust.sweep(r.rateLimitCounter.clock())
				ticks++
			}
		}
	}()

	return nil
}

// RateLimitRefusedVisitors lists the visitors the host level limit of a site refused within the last 24 hours (most first)
func (router *Router) RateLimitRefusedVisitors(host string) []RefusedVisitor {
	return router.rateLimitCounter.RefusedVisitors(host)
}

// RateLimitExemptCount is the number of requests of a site that skipped the limit through an exemption since the proxy started
func (router *Router) RateLimitExemptCount(host string) uint64 {
	return router.rateLimitCounter.ExemptCount(host)
}

// SetBurstStore connects the burst analytics of the host level limits to a database (restart safe history)
func (router *Router) SetBurstStore(st BurstStore) { router.rateLimitCounter.SetBurstStore(st) }

// FlushBurstAnalytics finishes the open slots and writes the analytics to the database (shutdown)
func (router *Router) FlushBurstAnalytics() { router.flushBurst(true) }

func (router *Router) flushBurst(persist bool) {
	router.rateLimitCounter.burstRoll()
	if !persist {
		return
	}
	var keep map[string]bool //sites that were deleted lose their history (an empty list never deletes: the rules may not be loaded yet)
	if router.ProxyEndpoints != nil {
		keep = map[string]bool{}
		router.ProxyEndpoints.Range(func(k, _ interface{}) bool {
			if s, ok := k.(string); ok {
				keep[s] = true
			}
			return true
		})
		if len(keep) == 0 {
			keep = nil
		}
	}
	//a site missing from the list is only forgotten when it is missing twice in a row (a reload may show a partial list)
	router.rateLimitCounter.burstPersist(keep)
}

// RateLimitBurstAnalytics returns the burst analytics of a site, false when the site does not exist
func (router *Router) RateLimitBurstAnalytics(host string) (BurstAnalytics, bool) {
	ep, err := router.LoadProxy(host)
	if err != nil || ep == nil {
		return BurstAnalytics{}, false
	}
	router.rateLimitCounter.burstRoll() //slots that ended are in the answer even when the 10 second tick has not run yet
	out := router.rateLimitCounter.BurstAnalyticsFor(ep.RootOrMatchingDomain, ep.RateLimit, ep.RateLimitBurst, ep.RateLimitDryRun)
	out.Enabled = ep.RequireRateLimit && ep.RateLimit > 0
	return out, true
}

// ForgetBurstAnalyticsExcept drops the analytics of sites that were deleted
func (router *Router) ForgetBurstAnalyticsExcept(keep map[string]bool) {
	router.rateLimitCounter.ForgetBurstExcept(keep)
}
