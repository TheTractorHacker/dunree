package dynamicproxy

import (
	"net/http"
	"strings"
)

/*
	Headers that tell a backend who the visitor is

	Backends behind a login trust them, so a visitor's own copy never gets through
	a rule with a login. Names are compared without case and with "_" read as "-",
	as CGI, WSGI and PHP backends read both as the same variable.
*/

var commonIdentityHeaders = []string{
	"remote-user", "remote-name", "remote-email", "remote-groups",
	"x-remote-user", "x-remote-name", "x-remote-email", "x-remote-groups",
	"x-auth-method", "x-auth-user", "x-auth-username", "x-auth-email", "x-auth-groups",
	"x-auth-request-user", "x-auth-request-email", "x-auth-request-groups",
	"x-auth-request-preferred-username", "x-auth-request-access-token",
	"x-forwarded-user", "x-forwarded-email", "x-forwarded-groups", "x-forwarded-preferred-username",
	"x-webauth-user", "x-webauth-name", "x-webauth-email", "x-webauth-groups", "x-webauth-role",
	"x-user", "x-username", "x-user-email", "x-authenticated-user",
	"x-authentik-username", "x-authentik-name", "x-authentik-email", "x-authentik-groups",
	"x-authentik-uid", "x-authentik-jwt",
}

func identityHeaderKey(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), "_", "-")
}

func requiresAuth(ep *ProxyEndpoint) bool {
	return ep != nil && ep.AuthenticationProvider != nil && ep.AuthenticationProvider.AuthMethod != AuthMethodNone
}

// scrubClientIdentityHeaders removes the common identity headers, and the extra ones this install's
// login providers are set up to send, from what the client sent
func scrubClientIdentityHeaders(r *http.Request, extra []string) {
	banned := map[string]bool{}
	for _, list := range [][]string{commonIdentityHeaders, extra} {
		for _, name := range list {
			banned[identityHeaderKey(name)] = true
		}
	}
	for name := range r.Header {
		if banned[identityHeaderKey(name)] {
			delete(r.Header, name)
		}
	}
}

// providerIdentityHeaders lists the identity headers the configured external login providers send
func (router *Router) providerIdentityHeaders() []string {
	names := []string{}
	if router.Option.ForwardAuthRouter != nil {
		names = append(names, router.Option.ForwardAuthRouter.IdentityHeaderNames()...)
	}
	if router.Option.OAuth2Router != nil {
		names = append(names, router.Option.OAuth2Router.IdentityHeaderNames()...)
	}
	return names
}
