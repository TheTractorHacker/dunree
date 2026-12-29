package dynamicproxy

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/TheTractorHacker/dunree/mod/abuse"
)

/*
	Signed-in visitors

	A proxy cannot check the login of the app behind it, but the app can: a request
	that carries a sign-in (token, API key or session cookie) to a path that needs
	one is only answered with success when the app accepted it. The owner lists
	those paths per site (RateLimitTrustPaths). A visitor address that gets such an
	answer is trusted on that site for a few hours: its rate limit is raised and
	ordinary refusals do not count toward an automatic ban.

	Nothing a visitor sends is trusted by itself. A public path must never be
	listed: it answers with success whatever cookie comes with the request. With no
	paths listed nobody is ever trusted. Repeated 401 / 403 answers end the trust.
	Trust belongs to an address, so everyone behind one address shares it; that is
	why the limit is raised and not removed.
*/

const (
	RateTrustFactor      = 10             //a trusted visitor gets this many times the site's rate and burst
	RateTrustTTL         = 12 * time.Hour //since the last accepted sign-in
	RateTrustMaxPaths    = 32
	rateTrustMaxPathLen  = 200
	rateTrustMaxVisitors = 100000
	rateTrustFailLimit   = 5 //refused sign-ins within rateTrustFailWindow that end the trust
	rateTrustFailWindow  = time.Minute
)

type trustedVisitor struct {
	paths     string //the sign-in paths the trust was earned under: it ends when the owner changes them
	until     time.Time
	fails     int
	failSince time.Time
}

// trustTable holds the trusted (site, address) pairs. The zero value is ready to use.
type trustTable struct {
	mu sync.Mutex
	m  map[string]*trustedVisitor
}

func (t *trustTable) grant(key, paths string, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[string]*trustedVisitor{}
	}
	v := t.m[key]
	if v == nil {
		if len(t.m) >= rateTrustMaxVisitors {
			return //full: the visitor keeps the normal limit
		}
		v = &trustedVisitor{}
		t.m[key] = v
	}
	v.paths, v.until = paths, now.Add(RateTrustTTL)
}

func (t *trustTable) refused(key string, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	v := t.m[key]
	if v == nil {
		return
	}
	if now.Sub(v.failSince) > rateTrustFailWindow {
		v.fails, v.failSince = 0, now
	}
	v.fails++
	if v.fails >= rateTrustFailLimit {
		delete(t.m, key)
	}
}

func (t *trustTable) trusted(key, paths string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	v := t.m[key]
	return v != nil && v.paths == paths && now.Before(v.until)
}

func (t *trustTable) sweep(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, v := range t.m {
		if !now.Before(v.until) {
			delete(t.m, k)
		}
	}
}

// NormalizeRateTrustPaths cleans the list of paths that need a sign-in
func NormalizeRateTrustPaths(in []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, p := range in {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		if !strings.HasPrefix(p, "/") || p == "/" || len(p) > rateTrustMaxPathLen || strings.ContainsAny(p, " ?#*%\\") || hasParentSegment(p) {
			return nil, errors.New("sign-in paths must start with / and name a part of the site, for example /api/users/me (not / alone, no spaces, ? or *)")
		}
		seen[p] = true
		out = append(out, p)
	}
	if len(out) > RateTrustMaxPaths {
		return nil, errors.New("too many sign-in paths (at most 32)")
	}
	return out, nil
}

// signInPathMatches: an entry matches itself and what is below it ("/api/assets" does not match "/api/assets-public")
func signInPathMatches(paths []string, path string) bool {
	for _, p := range paths {
		if path == p || (strings.HasPrefix(path, p) && (strings.HasSuffix(p, "/") || path[len(p)] == '/')) {
			return true
		}
	}
	return false
}

// carriesSignIn reports whether the request brought something an app signs people in with
func carriesSignIn(r *http.Request) bool {
	for _, h := range []string{"Authorization", "Cookie", "X-Api-Key", "X-Immich-User-Token", "X-Immich-Session-Token"} {
		if r.Header.Get(h) != "" {
			return true
		}
	}
	return false
}

// sharedLink reports a request that can succeed without an account: a public share link or a
// public part of the app. Such an answer proves nothing about who sent it.
func sharedLink(r *http.Request) bool {
	if r.Header.Get("X-Immich-Share-Key") != "" || r.Header.Get("X-Immich-Share-Slug") != "" {
		return true
	}
	for k := range r.URL.Query() {
		switch strings.ToLower(k) {
		case "key", "slug", "token", "share", "sharetoken":
			return true
		}
	}
	return strings.Contains(strings.ToLower(r.URL.Path), "/public")
}

// watchSignIn is called before a request is forwarded. The returned function takes the
// status the app answered with. It costs one length check on sites without sign-in paths.
func (router *Router) watchSignIn(r *http.Request, pe *ProxyEndpoint) func(status int) {
	if len(pe.RateLimitTrustPaths) == 0 || !pe.RequireRateLimit {
		return func(int) {}
	}
	ip := router.GetClientIPForEndpoint(r, pe)
	if ip == "" {
		return func(int) {}
	}
	key := bucketKey(pe.RootOrMatchingDomain, ip)
	//Decided now: the request is rewritten while it is forwarded
	proof := r.Method != http.MethodOptions && r.URL != nil && !hasParentSegment(r.URL.Path) &&
		signInPathMatches(pe.RateLimitTrustPaths, r.URL.Path) && !sharedLink(r) && carriesSignIn(r)
	paths := strings.Join(pe.RateLimitTrustPaths, "\n")
	return func(status int) {
		switch {
		case status == http.StatusUnauthorized || status == http.StatusForbidden:
			router.rateTrust.refused(key, router.rateLimitCounter.clock())
		case proof && status >= 200 && status < 300:
			router.rateTrust.grant(key, paths, router.rateLimitCounter.clock())
		}
	}
}

// signedInVisitor reports whether the address is currently trusted on the site, as it is set up now
func (router *Router) signedInVisitor(pe *ProxyEndpoint, ip string) bool {
	if pe == nil || !pe.RequireRateLimit || len(pe.RateLimitTrustPaths) == 0 {
		return false
	}
	return router.rateTrust.trusted(bucketKey(pe.RootOrMatchingDomain, ip), strings.Join(pe.RateLimitTrustPaths, "\n"), router.rateLimitCounter.clock())
}

// banExcused: refusals that a signed-in visitor's app causes by itself (a sync flood, a missing file, one stale link)
// do not count toward an automatic ban. Failed sign-ins, firewall and exploit blocks always count.
func (router *Router) banExcused(kind abuse.Kind, pe *ProxyEndpoint, ip string) bool {
	switch kind {
	case abuse.KindRateLimited, abuse.KindNotFound, abuse.KindForbidden:
		return router.signedInVisitor(pe, ip)
	}
	return false
}
