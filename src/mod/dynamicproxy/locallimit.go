package dynamicproxy

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"

	"github.com/TheTractorHacker/dunree/mod/netutils"
)

/*
	"Visitors on my own network skip rate limits"

	A rate limit is meant for strangers. The owner's own computers, phones and servers on the LAN (and, when asked,
	the addresses of a VPN such as NetBird or Tailscale) share one address range and would otherwise be counted like
	anybody else, so a busy page or a backup job on the LAN could get 429 answers.

	When the option is on, a visitor whose address is a loopback, private (10/8, 172.16/12, 192.168/16, fc00::/7)
	or link-local (169.254/16, fe80::/10) address skips three limiters: the site's host level limit, the path rule
	"rate_limit" action and the rules engine "rate_limit" action. With the VPN option 100.64.0.0/10 counts too.

	What it does NOT change:
	  - the admin login brute force protection and the CAPTCHA/SSO login limits stay on for everybody;
	  - the auto-ban already never bans a private address (mod/abuse, BanPrivate);
	  - WAF, access rules and every other check still apply.

	Safety rules (a blanket "local" rule must never switch limiting off for strangers):
	  - The address is the one the limiter itself uses (GetClientIPForEndpoint): forwarded headers are only believed from
	    the proxies the access rule trusts, so a spoofed X-Forwarded-For from a public address is never local.
	  - When Dunree sits behind a proxy or tunnel it does NOT trust, every visitor arrives from that proxy's (private)
	    address. Such a request normally carries forwarded headers that Dunree ignores. A request from a local peer that
	    carries ignored forwarded headers is therefore NOT treated as local (counted, and shown to the owner as a
	    warning), so an untrusted tunnel can never silently disable the limit for the whole internet.
	  - The check for those headers runs before the optional header sanitising removes them (abuseBegin).
*/

// Values of ProxyEndpoint.RateLimitLocal
const (
	RateLocalFollow = ""      //follow the global setting
	RateLocalSkip   = "skip"  //this site: local visitors skip the limit
	RateLocalLimit  = "limit" //this site: local visitors are limited like everybody else
)

// LocalRateSkip is the global setting
type LocalRateSkip struct {
	Enabled bool `json:"enabled"` //visitors on the own network skip the rate limits
	VPN     bool `json:"vpn"`     //100.64.0.0/10 (NetBird, Tailscale, carrier grade NAT) counts as the own network
	//The server's own public address counts too: computers at home that use a site's public name usually arrive
	//with it (the router turns them around), not with their 192.168.x.x address
	PublicIP bool `json:"publicip"`
}

type localRateState struct {
	cfg       atomic.Pointer[LocalRateSkip]
	skipped   atomic.Uint64 //requests that skipped a limit as local visitors
	refused   atomic.Uint64 //local visitors refused (429) while the option was off for the site
	ownPublic func() string //test seam, nil = the address the access controller looked up
	ambiguous atomic.Uint64 //requests from a local peer with ignored forwarded headers (an untrusted proxy in front?)
}

type localAmbiguousKey struct{}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// IsLocalAddress is true for loopback, private and link-local addresses, and with vpn for 100.64.0.0/10
func IsLocalAddress(a netip.Addr, vpn bool) bool {
	a = a.Unmap().WithZone("")
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() {
		return true
	}
	return vpn && a.Is4() && cgnatPrefix.Contains(a)
}

func parseLocalIP(ip string) (netip.Addr, bool) {
	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

// SetLocalRateSkip sets the global option (nil = off)
func (router *Router) SetLocalRateSkip(c LocalRateSkip) {
	router.localRate.cfg.Store(&c)
}

// LocalRateSkipConfig is the global option
func (router *Router) LocalRateSkipConfig() LocalRateSkip {
	if c := router.localRate.cfg.Load(); c != nil {
		return *c
	}
	return LocalRateSkip{}
}

// LocalRateStats are the counters shown to the owner
type LocalRateStats struct {
	Skipped   uint64 `json:"skipped"`   //requests from the own network that skipped a limit
	Refused   uint64 `json:"refused"`   //requests from the own network that were refused by a limit
	Ambiguous uint64 `json:"ambiguous"` //requests from a local address with forwarded headers Dunree ignores
}

func (router *Router) LocalRateStats() LocalRateStats {
	return LocalRateStats{router.localRate.skipped.Load(), router.localRate.refused.Load(), router.localRate.ambiguous.Load()}
}

var forwardedHeaderNames = []string{
	"X-Forwarded-For", "X-Real-Ip", "Forwarded", "CF-Connecting-IP", "Fastly-Client-IP", "True-Client-IP", "X-Client-IP",
}

func hasForwardedHeaders(r *http.Request) bool {
	for _, h := range forwardedHeaderNames {
		if len(r.Header.Values(h)) > 0 {
			return true
		}
	}
	return false
}

// ownPublicAddress reports whether a is the public address of this server's connection
func (router *Router) ownPublicAddress(a netip.Addr) bool {
	lookup := router.localRate.ownPublic
	if lookup == nil {
		if router.Option == nil || router.Option.AccessController == nil {
			return false
		}
		lookup = router.Option.AccessController.PublicIP
	}
	own, ok := parseLocalIP(lookup())
	return ok && !own.IsLoopback() && own == a //"127.0.0.1" stands for "not looked up"
}

// markLocalPeer runs before anything can remove client address headers. When the direct peer is a local address and the
// request carries forwarded headers, the real visitor may be somebody else (the peer is a proxy): remember it.
func (router *Router) markLocalPeer(r *http.Request) *http.Request {
	if len(r.RemoteAddr) == 0 {
		return r
	}
	peer, ok := parseLocalIP(netutils.GetRequesterIPUntrusted(r))
	if !ok || !(IsLocalAddress(peer, true) || router.ownPublicAddress(peer)) || !hasForwardedHeaders(r) {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), localAmbiguousKey{}, true))
}

// localVisitor reports whether the request comes from the owner's own network (ip is the limiter's client address)
// and the site skips its limits for it. The counter is not touched.
func (router *Router) localVisitor(r *http.Request, ip string, pe *ProxyEndpoint) bool {
	mode := RateLocalFollow
	if pe != nil {
		mode = pe.RateLimitLocal
	}
	if mode == RateLocalLimit {
		return false
	}
	cfg := router.LocalRateSkipConfig()
	if !cfg.Enabled && mode != RateLocalSkip {
		return false
	}
	a, ok := parseLocalIP(ip)
	if !ok || !(IsLocalAddress(a, cfg.VPN) || cfg.PublicIP && router.ownPublicAddress(a)) {
		return false
	}
	if r.Context().Value(localAmbiguousKey{}) != nil {
		//The limiter's address is the connection address (no trusted proxy gave a better one) while the request carried
		//forwarded headers: the peer may be an untrusted proxy or tunnel. Do not call that visitor local.
		if peer, ok := parseLocalIP(netutils.GetRequesterIPUntrusted(r)); ok && peer == a {
			router.localRate.ambiguous.Add(1)
			return false
		}
	}
	return true
}

// skipLocal is localVisitor plus the counter of requests that skipped a limit
func (router *Router) skipLocal(r *http.Request, ip string, pe *ProxyEndpoint) bool {
	if router.localVisitor(r, ip, pe) {
		router.localRate.skipped.Add(1)
		return true
	}
	return false
}

// noteLocalRefused counts a refusal of a visitor on the own network (the suggestion "turn this on" is based on it)
func (router *Router) noteLocalRefused(ip string) {
	if a, ok := parseLocalIP(ip); ok && (IsLocalAddress(a, true) || router.ownPublicAddress(a)) {
		router.localRate.refused.Add(1)
	}
}
