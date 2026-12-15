package auth

import (
	"net"
	"net/http"
	"strings"
	"sync/atomic"
)

/*
	Is this request HTTPS, for the Secure flag of the session cookie?

	A request that arrived over TLS on the admin port is HTTPS. Behind a reverse proxy that ends TLS the admin port
	itself sees plain HTTP, and the proxy says so with X-Forwarded-Proto (or the Forwarded header). That statement is
	believed ONLY when the direct peer of the connection is a trusted proxy (the same list the rest of Dunree uses):
	any other client can write those headers too, and must not be able to change how the cookie is issued.

	Without a registered check nothing is believed and only r.TLS counts (the behaviour before beta.10).
*/

var trustedPeerCheck atomic.Pointer[func(ip string) bool]

// SetTrustedProxyCheck registers the function that tells whether a direct peer address is a trusted proxy
func SetTrustedProxyCheck(fn func(ip string) bool) {
	if fn == nil {
		trustedPeerCheck.Store(nil)
		return
	}
	trustedPeerCheck.Store(&fn)
}

// RequestIsHTTPS reports whether the client's connection to Dunree (or to the trusted proxy in front of it) is TLS
func RequestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	fn := trustedPeerCheck.Load()
	if fn == nil {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if !(*fn)(host) {
		return false
	}
	return forwardedProtoIsHTTPS(r)
}

// forwardedProtoIsHTTPS reads the scheme the trusted proxy reports. With a chain of proxies the first value is the
// one nearest the visitor, which is the connection the browser really has.
func forwardedProtoIsHTTPS(r *http.Request) bool {
	if v := r.Header.Values("X-Forwarded-Proto"); len(v) > 0 {
		first := strings.TrimSpace(strings.Split(v[0], ",")[0])
		return strings.EqualFold(first, "https")
	}
	for _, f := range r.Header.Values("Forwarded") {
		first := strings.Split(f, ",")[0]
		for _, part := range strings.Split(first, ";") {
			part = strings.TrimSpace(part)
			if len(part) > 6 && strings.EqualFold(part[:6], "proto=") {
				return strings.EqualFold(strings.Trim(part[6:], `"`), "https")
			}
		}
	}
	return false
}
