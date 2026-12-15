package dynamicproxy

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"

	"github.com/TheTractorHacker/dunree/mod/cluster"
)

/*
	health.go

	Serves /.dunree/health (and /.zoraxy/health, the path existing monitors probe) on the proxy listeners before any host routing so
	external load balancers and keepalived scripts get an answer regardless
	of the Host header. Only these exact paths are intercepted.
*/

// sessionSecretFor returns the key input for session signing. Without a SessionSecret it is random for this
// process: never HostUUID, which is not secret (it is sent to every upstream as X-Forwarded-Server).
func sessionSecretFor(o *RouterOption) string {
	if o.SessionSecret != "" {
		return o.SessionSecret
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("dynamicproxy: cannot read system randomness: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// activeEndpointCount counts enabled proxy endpoints.
func (router *Router) activeEndpointCount() int {
	n := 0
	router.ProxyEndpoints.Range(func(_, v any) bool {
		if ep, ok := v.(*ProxyEndpoint); ok && !ep.Disabled {
			n++
		}
		return true
	})
	return n
}

// ServeHealth answers the health request if it is one and returns true when
// the request was handled.
func (router *Router) ServeHealth(w http.ResponseWriter, r *http.Request) bool {
	h := router.Option.Health
	if h == nil || !cluster.IsHealthRequest(r) {
		return false
	}
	return h.Serve(w, r, router.Running && router.Root != nil, router.activeEndpointCount())
}

// withHealth wraps a handler so the health path is answered first.
func (router *Router) withHealth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if router.deployRoleEntry(w, r) { //deployment role: peer gate and forwarded header hardening (off in standalone)
			return
		}
		if router.ServeHealth(w, r) {
			return
		}
		next.ServeHTTP(w, r)
	})
}
