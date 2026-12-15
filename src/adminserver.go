package main

import (
	"net/http"
	"time"
)

/*
	adminserver.go

	Builds the http.Server used by the management interface listeners (plain
	HTTP, HTTPS and the plugin loopback). A bare http.Serve has no timeouts at
	all, so a client that can reach the admin port could hold connections open
	forever by stalling in the TLS handshake or trickling request headers
	(slowloris), before the allow-list or any authentication runs.
*/

const (
	//Time allowed to send the complete request headers. net/http also applies
	//it to the TLS handshake of a connection accepted as a *tls.Conn.
	adminReadHeaderTimeout = 10 * time.Second
	//Time an idle keep-alive connection is kept open between requests
	adminIdleTimeout = 120 * time.Second
	//Upper bound of the request line plus headers
	adminMaxHeaderBytes = 1 << 20
)

// newAdminHTTPServer returns a http.Server for the management interface with
// header, handshake and idle timeouts set.
//
// ReadTimeout and WriteTimeout are deliberately left unset: they cover the
// whole request body and response, and would cut off large uploads (config
// restore, update packages) and long lived responses (log streaming, SSE).
// Hijacked connections (websocket) have their deadlines cleared by net/http.
func newAdminHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           noFramingHandler(handler),
		ReadHeaderTimeout: adminReadHeaderTimeout,
		IdleTimeout:       adminIdleTimeout,
		MaxHeaderBytes:    adminMaxHeaderBytes,
	}
}

// noFramingHandler stops other sites (and other ports of the same host) from putting the admin interface in a frame
// and overlaying its buttons (clickjacking). The session cookie is SameSite=Lax, so a page on a sibling origin of the
// same host would otherwise get the logged-in UI. The admin UI frames only its own pages (side panels, previews,
// plugin and terminal pages), which are same-origin, so "self" is enough. A handler that sets its own policy
// (the plugin UI sandbox, the CAPTCHA preview) overrides the Content-Security-Policy, X-Frame-Options still holds.
// nosniff and Referrer-Policy: same-origin: a browser does not guess a file's type, and the address of an admin page
// is not sent to another site. base-uri and object-src close two injection routes that no page of the UI uses (a <base> tag, <object>/<embed>).
// A script-src policy is not set on purpose: the UI is built on inline scripts and handlers, so a policy that allows
// them would add nothing and one that does not would break every page.
func noFramingHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", "SAMEORIGIN")
		h.Set("Content-Security-Policy", "frame-ancestors 'self'; base-uri 'self'; object-src 'none'")
		h.Set("X-Content-Type-Options", "nosniff") //content types of the embedded files are set explicitly: adminmime.go
		h.Set("Referrer-Policy", "same-origin")    //admin addresses (host names, ids in the path) never leave for another site
		next.ServeHTTP(w, r)
	})
}
