package dynamicproxy

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy/loadbalance"
	"github.com/TheTractorHacker/dunree/mod/utils"
)

/*
	Upstreams that point back at this proxy

	A rule whose upstream is the name of another rule on one of this proxy's own
	ports is served by that rule directly, without a round trip through the
	network. That is only a shortcut: the target rule's whole protection chain
	(access lists, WAF, rate limits, login ...) still runs.
*/

// Most shortcuts one request may take before it is taken to be going in circles
const maxUpstreamSwaps = 3

type upstreamSwapKey struct{}

// upstreamSwap is what a request that took the shortcut carries along
type upstreamSwap struct {
	depth            int
	identityScrubbed bool //client identity headers are gone already, the ones there now are Dunree's
}

func swapState(r *http.Request) upstreamSwap {
	s, _ := r.Context().Value(upstreamSwapKey{}).(upstreamSwap)
	return s
}

// upstreamNameAndPort splits an upstream address ("host", "host:port", "host:port/base")
func upstreamNameAndPort(upstream *loadbalance.Upstream) (string, int) {
	origin := upstream.OriginIpOrDomain
	if _, rest, found := strings.Cut(origin, "://"); found {
		origin = rest
	}
	u, err := url.Parse("//" + origin)
	if err != nil {
		return "", 0
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		port = 80
		if upstream.RequireTLS {
			port = 443
		}
	}
	return utils.NormalizeHostname(u.Hostname()), port
}

// ruleNamedExactly returns the rule saved under this very name: no wildcard and no alias match
func (router *Router) ruleNamedExactly(name string) *ProxyEndpoint {
	if name == "" || strings.ContainsAny(name, "*?[") {
		return nil
	}
	if ep, ok := router.ProxyEndpoints.Load(name); ok {
		return ep.(*ProxyEndpoint)
	}
	return nil
}

// listensOn reports whether port is one of the ports this proxy takes visitors on
func (router *Router) listensOn(port int) bool {
	if port == router.Option.Port {
		return true
	}
	if router.Option.ListenOnPort80 && port == router.HttpListenPort() {
		return true
	}
	for addr := range router.GetCommonListeningPorts() {
		if _, p, err := net.SplitHostPort(addr); err == nil && p == strconv.Itoa(port) {
			return true
		}
	}
	return false
}

type selfAnswer struct {
	self    bool
	expires time.Time
}

var selfNames sync.Map //name -> selfAnswer

// nameMayBeThisProxy reports whether connecting to name can end up here: it resolves to this machine,
// to a public address (which a router may send back here) or not at all. A name that resolves to
// another machine of the local network is that machine.
func nameMayBeThisProxy(name string) bool {
	if a, ok := selfNames.Load(name); ok && time.Now().Before(a.(selfAnswer).expires) {
		return a.(selfAnswer).self
	}
	self := true
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if ips, err := net.DefaultResolver.LookupIP(ctx, "ip", name); err == nil {
		self = addressesMayBeThisProxy(ips, localAddresses())
	}
	selfNames.Store(name, selfAnswer{self: self, expires: time.Now().Add(30 * time.Second)})
	return self
}

func addressesMayBeThisProxy(ips []net.IP, local []net.IP) bool {
	for _, ip := range ips {
		if ip.IsLoopback() || ip.IsUnspecified() {
			return true
		}
		for _, l := range local {
			if l.Equal(ip) {
				return true
			}
		}
	}
	for _, ip := range ips {
		if ip.IsPrivate() || ip.IsLinkLocalUnicast() {
			return false
		}
	}
	return true
}

func localAddresses() []net.IP {
	ips := []net.IP{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ips
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			ips = append(ips, n.IP)
		}
	}
	return ips
}

// usesLoginSession reports whether the rule signs visitors in with a session cookie. Such a session
// belongs to the rule's own host name, so it cannot be checked on a request made to another one.
func usesLoginSession(ep *ProxyEndpoint) bool {
	if ep.AuthenticationProvider == nil {
		return false
	}
	switch ep.AuthenticationProvider.AuthMethod {
	case AuthMethodForward, AuthMethodOauth2, AuthMethodZorxAuth:
		return true
	}
	return false
}

var loggedSwapNotes sync.Map //message -> struct{}

func (h *ProxyHandler) logOnce(message string) {
	if _, seen := loggedSwapNotes.LoadOrStore(message, struct{}{}); !seen && h.Parent.Option.Logger != nil {
		h.Parent.Option.Logger.PrintAndLog("proxy", message, nil)
	}
}

// upstreamHostSwap serves a request whose upstream is another rule of this proxy by that rule.
// It returns true when the request has been answered, false to send it to the upstream as usual.
func (h *ProxyHandler) upstreamHostSwap(w http.ResponseWriter, r *http.Request, selectedUpstream *loadbalance.Upstream, currentTarget *ProxyEndpoint) bool {
	if selectedUpstream.IsUnix() {
		return false //unix socket upstreams never loop back to a hostname rule
	}
	name, port := upstreamNameAndPort(selectedUpstream)
	target := h.Parent.ruleNamedExactly(name)
	if target == nil || target == currentTarget {
		return false
	}
	if !h.Parent.listensOn(port) || !nameMayBeThisProxy(name) {
		h.logOnce("The upstream " + selectedUpstream.OriginIpOrDomain + " has the same name as a proxy rule, but it is not one of this proxy's ports and addresses: requests are sent to that server, not to the rule")
		return false
	}
	if !target.IsEnabled() {
		serveProxyRequestError(w, r, 521, h.Parent, ErrorTemplateRPError)
		h.Parent.logRequest(r, false, 521, "host-http", r.Host, name, currentTarget)
		return true
	}
	if usesLoginSession(target) {
		h.logOnce("Requests refused: the upstream " + selectedUpstream.OriginIpOrDomain + " is the proxy rule " + target.RootOrMatchingDomain + ", which requires a sign-in that cannot work through another host name. Point the upstream at the server behind that rule instead")
		serveProxyRequestError(w, r, 521, h.Parent, ErrorTemplateRPError)
		h.Parent.logRequest(r, false, 521, "host-http", r.Host, name, currentTarget)
		return true
	}
	state := swapState(r)
	if state.depth >= maxUpstreamSwaps {
		http.Error(w, "508 - Loop Detected", http.StatusLoopDetected)
		h.Parent.logRequest(r, false, http.StatusLoopDetected, "host-http", r.Host, name, currentTarget)
		return true
	}
	state.depth++
	state.identityScrubbed = state.identityScrubbed || (currentTarget != nil && requiresAuth(currentTarget))
	r = r.WithContext(context.WithValue(r.Context(), upstreamSwapKey{}, state))
	if h.runEndpointChain(w, r, target, name) {
		return true
	}
	h.hostRequest(w, r, target)
	return true
}
