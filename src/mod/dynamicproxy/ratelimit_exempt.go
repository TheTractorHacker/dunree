package dynamicproxy

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

/*
	Rate limit exemptions ("never rate limit these visitors")

	A site can list visitors, paths and long lived streams that skip its host level rate limit. The list
	is part of the proxy rule (RateLimitExempt), so it is saved with the rule, copied by the cluster
	sync and by the export, and every edit builds a new rule object: the compiled form below is built
	once per rule object and never changes afterwards (never edit a published list in place).

	Safety rules:
	  - Visitors are matched on the address the limiter itself uses (GetClientIPForEndpoint), which only
	    trusts forwarded headers from the proxies the access rule trusts. A spoofed X-Forwarded-For
	    therefore cannot grant an exemption.
	  - A path exemption is never applied to a path that contains a ".." segment (the upstream could
	    resolve it to a different place).
	  - The secret header is compared in constant time, the secret is random and made by the server.
	  - Long lived streams (websocket upgrade, gRPC) are recognised from request headers a visitor can
	    send too, so that option is an explicit opt in and is explained as such in the UI.
	  - An empty list costs one nil check per request.
*/

const (
	RateExemptMaxEntries = 256 //visitor entries per site
	RateExemptMaxPaths   = 64  //path prefixes per site
	RateExemptHeader     = "X-Dunree-Exempt"
	rateExemptMaxPathLen = 200
	rateExemptMaxNote    = 80
	rateExemptSecretLen  = 32 //random bytes, 64 hex characters
)

// RateLimitExemptEntry is one exempt visitor or network
type RateLimitExemptEntry struct {
	Network string `json:"Network"`           //an address or a CIDR range, IPv4 or IPv6
	Note    string `json:"Note,omitempty"`    //what it is (a plain label for the owner)
	Added   int64  `json:"Added,omitempty"`   //unix seconds
	Expires int64  `json:"Expires,omitempty"` //unix seconds, 0 = never
}

// RateLimitExempt is the exemption list of a site
type RateLimitExempt struct {
	Entries     []RateLimitExemptEntry `json:"Entries,omitempty"`
	Paths       []string               `json:"Paths,omitempty"`       //path prefixes that skip the limit
	SkipStreams bool                   `json:"SkipStreams,omitempty"` //websocket upgrades and gRPC calls skip the limit
	Secret      string                 `json:"Secret,omitempty"`      //random token; a request with it in the X-Dunree-Exempt header skips the limit

	compiled atomic.Pointer[compiledExempt] `json:"-"`
}

type exemptNet struct {
	p   netip.Prefix
	exp int64
}

type compiledExempt struct {
	exact   map[netip.Addr]int64 //single addresses -> expiry (0 = never)
	nets    []exemptNet
	paths   []string
	streams bool
	secret  []byte
}

// IsEmpty reports whether nothing is exempt
func (e *RateLimitExempt) IsEmpty() bool {
	return e == nil || (len(e.Entries) == 0 && len(e.Paths) == 0 && !e.SkipStreams && e.Secret == "")
}

func (e *RateLimitExempt) compile() *compiledExempt {
	if c := e.compiled.Load(); c != nil {
		return c
	}
	c := &compiledExempt{exact: map[netip.Addr]int64{}, streams: e.SkipStreams, paths: e.Paths}
	for _, en := range e.Entries {
		p, err := parseExemptNetwork(en.Network)
		if err != nil {
			continue
		}
		if p.IsSingleIP() {
			c.exact[p.Addr()] = en.Expires
		} else {
			c.nets = append(c.nets, exemptNet{p, en.Expires})
		}
	}
	if e.Secret != "" {
		c.secret = []byte(e.Secret)
	}
	e.compiled.Store(c)
	return c
}

// parseExemptNetwork reads "1.2.3.4", "1.2.3.0/24", "2001:db8::/64", "::ffff:1.2.3.4" into a canonical prefix.
// IPv4-mapped IPv6 addresses become plain IPv4 so they match what the limiter sees.
func parseExemptNetwork(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 64 {
		return netip.Prefix{}, errors.New("empty address")
	}
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("%q is not an IP address or network", s)
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("%q is not an IP address or network", s)
	}
	a := p.Addr()
	if a.Is4In6() { //::ffff:1.2.3.0/120 style: the prefix covers the IPv4 part only if it is long enough
		if p.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("%q is too broad", s)
		}
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	p = p.Masked()
	min := 8
	if p.Addr().Is6() {
		min = 32
	}
	if p.Bits() < min {
		return netip.Prefix{}, fmt.Errorf("%q is too broad: the range must be at least /%d", s, min)
	}
	return p, nil
}

func (c *compiledExempt) matchIP(ip string, now int64) bool {
	if len(c.exact) == 0 && len(c.nets) == 0 {
		return false
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap().WithZone("")
	if exp, ok := c.exact[a]; ok && (exp == 0 || exp > now) {
		return true
	}
	for _, n := range c.nets {
		if (n.exp == 0 || n.exp > now) && n.p.Contains(a) {
			return true
		}
	}
	return false
}

// hasDotDot is true when a path has a ".." segment
func hasDotDot(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func (c *compiledExempt) matchPath(p string) bool {
	if len(c.paths) == 0 || hasDotDot(p) {
		return false
	}
	for _, pre := range c.paths {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// isLongLivedStream: a websocket upgrade or a gRPC call
func isLongLivedStream(r *http.Request) bool {
	if ct := r.Header.Get("Content-Type"); len(ct) >= 16 && strings.EqualFold(ct[:16], "application/grpc") {
		return true
	}
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return true
	}
	return false
}

// Exemption reasons, counted and shown by the Burst traffic panel
const (
	exemptByVisitor = "visitor"
	exemptByPath    = "path"
	exemptByStream  = "stream"
	exemptBySecret  = "secret"
)

// match returns why the request skips the limiter, "" when it does not. ip is the limiter's client address.
func (e *RateLimitExempt) match(r *http.Request, ip string, now time.Time) string {
	c := e.compile()
	if c.matchIP(ip, now.Unix()) {
		return exemptByVisitor
	}
	if c.matchPath(r.URL.Path) {
		return exemptByPath
	}
	if c.streams && isLongLivedStream(r) {
		return exemptByStream
	}
	if c.secret != nil {
		if v := r.Header.Get(RateExemptHeader); v != "" && subtle.ConstantTimeCompare([]byte(v), c.secret) == 1 {
			r.Header.Del(RateExemptHeader) //the upstream never sees the secret
			return exemptBySecret
		}
	}
	return ""
}

// NewRateExemptSecret makes a random secret for the exemption header
func NewRateExemptSecret() string {
	b := make([]byte, rateExemptSecretLen)
	if _, err := rand.Read(b); err != nil {
		panic("no randomness: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func validExemptPath(p string) error {
	if p == "" || p[0] != '/' || len(p) > rateExemptMaxPathLen {
		return fmt.Errorf("the path %q must start with / and be shorter than %d characters", p, rateExemptMaxPathLen)
	}
	if hasDotDot(p) || strings.ContainsAny(p, "?# \t\r\n\\") || hasControl(p) {
		return fmt.Errorf("the path %q is not valid", p)
	}
	return nil
}

// NormalizeRateLimitExempt validates a list and returns a clean copy (canonical networks, no duplicates, no expired
// entries). nil comes back when nothing is exempt. keepSecret is the secret already stored (the form never carries it).
func NormalizeRateLimitExempt(in *RateLimitExempt, now time.Time) (*RateLimitExempt, error) {
	if in == nil {
		return nil, nil
	}
	out := &RateLimitExempt{SkipStreams: in.SkipStreams}
	if in.Secret != "" {
		if len(in.Secret) < 32 || len(in.Secret) > 128 || strings.Trim(in.Secret, "0123456789abcdef") != "" {
			return nil, errors.New("invalid exemption secret")
		}
		out.Secret = in.Secret
	}
	seen := map[string]int{}
	for _, en := range in.Entries {
		if en.Expires != 0 && en.Expires <= now.Unix() {
			continue //expired
		}
		p, err := parseExemptNetwork(en.Network)
		if err != nil {
			return nil, err
		}
		if len(en.Note) > rateExemptMaxNote || hasControl(en.Note) {
			return nil, errors.New("the note is too long or has odd characters")
		}
		en.Network = p.String()
		if p.IsSingleIP() {
			en.Network = p.Addr().String()
		}
		if i, dup := seen[en.Network]; dup {
			//keep the longer lasting one
			cur := out.Entries[i]
			if cur.Expires != 0 && (en.Expires == 0 || en.Expires > cur.Expires) {
				out.Entries[i].Expires = en.Expires
			}
			continue
		}
		if len(out.Entries) >= RateExemptMaxEntries {
			return nil, fmt.Errorf("at most %d exempt visitors per site", RateExemptMaxEntries)
		}
		seen[en.Network] = len(out.Entries)
		out.Entries = append(out.Entries, en)
	}
	pseen := map[string]bool{}
	for _, p := range in.Paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if err := validExemptPath(p); err != nil {
			return nil, err
		}
		if pseen[p] {
			continue
		}
		if len(out.Paths) >= RateExemptMaxPaths {
			return nil, fmt.Errorf("at most %d exempt paths per site", RateExemptMaxPaths)
		}
		pseen[p] = true
		out.Paths = append(out.Paths, p)
	}
	sort.Strings(out.Paths)
	if out.IsEmpty() {
		return nil, nil
	}
	return out, nil
}

// MergeRateLimitExempt adds the entries and paths of add to cur (a template or bulk action never removes anything)
func MergeRateLimitExempt(cur, add *RateLimitExempt, now time.Time) (*RateLimitExempt, error) {
	if add == nil {
		return cur, nil
	}
	m := &RateLimitExempt{}
	if cur != nil {
		m.Entries = append(m.Entries, cur.Entries...)
		m.Paths = append(m.Paths, cur.Paths...)
		m.SkipStreams, m.Secret = cur.SkipStreams, cur.Secret
	}
	m.Entries = append(m.Entries, add.Entries...)
	m.Paths = append(m.Paths, add.Paths...)
	m.SkipStreams = m.SkipStreams || add.SkipStreams
	return NormalizeRateLimitExempt(m, now)
}

// CloneRateLimitExempt copies a list (the compiled cache is not shared)
func CloneRateLimitExempt(e *RateLimitExempt) *RateLimitExempt {
	if e == nil {
		return nil
	}
	return &RateLimitExempt{
		Entries: append([]RateLimitExemptEntry(nil), e.Entries...), Paths: append([]string(nil), e.Paths...),
		SkipStreams: e.SkipStreams, Secret: e.Secret,
	}
}

// MaskRateLimitExemptSecret removes the X-Dunree-Exempt secret from this endpoint value, for answers that go to a
// reader who must not be able to skip the rate limit (viewers, read-only API tokens). It works on a copy of the list,
// so calling it on a live endpoint would still leave the list the proxy uses alone; callers pass a CopyEndpoint anyway.
// The "has a secret" fact stays available through the exemption API (hasSecret).
func (pe *ProxyEndpoint) MaskRateLimitExemptSecret() {
	if pe == nil || pe.RateLimitExempt == nil || pe.RateLimitExempt.Secret == "" {
		return
	}
	c := CloneRateLimitExempt(pe.RateLimitExempt)
	c.Secret = ""
	pe.RateLimitExempt = c
}

// Covers reports whether the address is exempt by its address entries now (used to hide visitors that are
// already exempt from the "refused recently" list)
func (e *RateLimitExempt) Covers(ip string, now time.Time) bool {
	return e != nil && e.compile().matchIP(ip, now.Unix())
}
