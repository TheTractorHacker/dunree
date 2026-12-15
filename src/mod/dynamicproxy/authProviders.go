package dynamicproxy

import (
	"errors"
	"net/http"

	"github.com/TheTractorHacker/dunree/mod/auth/sso/oauth2"
	"github.com/TheTractorHacker/dunree/mod/netutils"
	"github.com/TheTractorHacker/dunree/mod/pathmatch"
)

/*
	authProviders.go

	This script handle authentication providers
*/

/*
Central Authentication Provider Router

This function will route the request to the correct authentication provider
if the return value is true, do not continue to the next handler

handleAuthProviderRouting takes in 4 parameters:
- sep: the ProxyEndpoint object
- w: the http.ResponseWriter object
- r: the http.Request object
- h: the ProxyHandler object

and return a boolean indicate if the request is written to http.ResponseWriter
- true: the request is handled, do not write to http.ResponseWriter
- false: the request is not handled (usually means auth ok), continue to the next handler
*/
func handleAuthProviderRouting(sep *ProxyEndpoint, w http.ResponseWriter, r *http.Request, h *ProxyHandler) bool {
	if sep == nil || sep.AuthenticationProvider == nil {
		//No provider configured, same as AuthMethodNone
		return false
	}
	requestHostname := r.Host

	// rejected records a failed authentication in the blocked-request log (access log lines are written here)
	rejected := func(kind string, status int, detail string) {
		clientIP := h.Parent.GetClientIPForEndpoint(r, sep)
		h.Parent.Option.Logger.LogHTTPRequest(r, "host-http", 401, requestHostname, "", clientIP)
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			h.Parent.logRequestDetail(r, false, status, "auth-"+kind, requestHostname, "", sep, detail)
		}
	}

	switch sep.AuthenticationProvider.AuthMethod {
	case AuthMethodBasic:
		_, _, hadCreds := r.BasicAuth()
		err := h.handleBasicAuthRouting(w, r, sep)
		if err != nil {
			// a request without credentials is just the browser asking for the login prompt, not a failure
			status := 0
			if hadCreds {
				status = http.StatusUnauthorized
			}
			rejected("basic", status, "basic auth: wrong username or password")
			return true
		}
	case AuthMethodForward:
		if h.Parent.externalAuthExempt(sep, r) {
			//Exception rule matched: skip the SSO check, but never forward client supplied identity headers
			if fr := h.Parent.Option.ForwardAuthRouter; fr != nil {
				fr.ScrubIdentityHeaders(r)
			}
			break
		}
		sw := &statusSniffer{ResponseWriter: w}
		err := h.handleForwardAuth(sw, r)
		if err != nil {
			rejected("forward", sw.status, "forward auth refused the request")
			return true
		}
	case AuthMethodOauth2:
		if h.Parent.externalAuthExempt(sep, r) {
			if or := h.Parent.Option.OAuth2Router; or != nil {
				or.ScrubIdentityHeaders(r)
			}
			break
		}
		sw := &statusSniffer{ResponseWriter: w}
		err := h.handleOAuth2Auth(sw, r, sep)
		if err != nil {
			rejected("oauth2", sw.status, "OAuth2 / OIDC refused the request")
			return true
		}
	case AuthMethodZorxAuth:
		sw := &statusSniffer{ResponseWriter: w}
		err := h.handleZorxAuth(sw, r, sep)
		if err != nil {
			rejected("zorxauth", sw.status, "Zorxauth refused the request")
			return true
		}
	}

	//No authentication provider, do not need to handle
	return false
}

/* Basic Auth */
func (h *ProxyHandler) handleBasicAuthRouting(w http.ResponseWriter, r *http.Request, pe *ProxyEndpoint) error {
	//Wrapper for oop style
	return handleBasicAuthIP(w, r, pe, h.Parent.trustedRequesterIP)
}

// basicAuthExceptionMatched reports whether the request is exempt from basic auth
// by one of the configured exception rules.
func basicAuthExceptionMatched(pe *ProxyEndpoint, r *http.Request) bool {
	return basicAuthExceptionMatchedIP(pe, r, nil)
}

// basicAuthExceptionMatchedIP is basicAuthExceptionMatched with the resolver used for rules that
// trust proxy headers (UseTrustedProxy); nil = netutils.GetRequesterIP
func basicAuthExceptionMatchedIP(pe *ProxyEndpoint, r *http.Request, ipOf func(*http.Request) string) bool {
	if pe == nil || pe.AuthenticationProvider == nil || pathForcesAuth(r) {
		return false
	}
	//A path exception only applies to a request path in canonical form. Anything else (dot segments, ";param"
	//segments, backslashes, encoded slashes, double slashes) is read differently by some upstreams
	//(Tomcat, IIS), so it must never skip authentication: fail closed
	requestTarget, pathOK := pathmatch.CanonicalPath(pathmatch.RequestTarget(r))
	for _, exceptionRule := range pe.AuthenticationProvider.BasicAuthExceptionRules {
		if exceptionRule == nil {
			continue
		}
		exceptionType := exceptionRule.RuleType
		switch exceptionType {
		case AuthExceptionType_Paths:
			if !pathOK {
				continue
			}
			//Path matching is case sensitive unless the rule opts out of it
			if pathmatch.CanonicalWithinPrefix(requestTarget, exceptionRule.PathPrefix, exceptionRule.CaseInsensitive) {
				return true
			}
		case AuthExceptionType_CIDR:
			// By default, use the untrusted (RemoteAddr-only) IP to prevent header-spoofing bypass.
			// Only trust proxy headers (X-Real-Ip, CF-Connecting-IP, etc.) when the rule
			// was explicitly configured with UseTrustedProxy = true.
			var requesterIp string
			if exceptionRule.UseTrustedProxy {
				requesterIp = exceptionIP(ipOf, r)
			} else {
				requesterIp = netutils.GetRequesterIPUntrusted(r)
			}
			if requesterIp != "" {
				if requesterIp == exceptionRule.CIDR {
					// This IP is excluded from basic auth
					return true
				}

				wildcardMatch := netutils.MatchIpWildcard(requesterIp, exceptionRule.CIDR)
				if wildcardMatch {
					// This IP is excluded from basic auth
					return true
				}

				cidrMatch := netutils.MatchIpCIDR(requesterIp, exceptionRule.CIDR)
				if cidrMatch {
					// This IP is excluded from basic auth
					return true
				}
			}
		default:
			//Unknown exception type, skip this rule
			continue
		}
	}
	return false
}

// Handle basic auth logic
// do not write to http.ResponseWriter if err return is not nil (already handled by this function)
func handleBasicAuth(w http.ResponseWriter, r *http.Request, pe *ProxyEndpoint) error {
	return handleBasicAuthIP(w, r, pe, nil)
}

func handleBasicAuthIP(w http.ResponseWriter, r *http.Request, pe *ProxyEndpoint, ipOf func(*http.Request) string) error {
	//The identity header is only ever set by us, after a successful login below: never forward a client value
	r.Header.Del("X-Remote-User")
	if pe.basicScopeErr != nil {
		//Broken scope config: never fall back to "no authentication"
		http.Error(w, "503 - Basic auth scope misconfigured", http.StatusServiceUnavailable)
		return pe.basicScopeErr
	}
	if !basicAuthInScope(pe, r) {
		//Outside the protected path prefixes. The identity header is only ever set by us
		r.Header.Del("X-Remote-User")
		return nil
	}
	if basicAuthExceptionMatchedIP(pe, r, ipOf) {
		return nil
	}

	u, p, ok := r.BasicAuth()
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="Restricted"`)
		w.WriteHeader(401)
		w.Write([]byte("401 - Unauthorized"))
		return errors.New("unauthorized")
	}

	//Check for the credentials to see if there is one matching
	matchingFound := verifyBasicAuthCredentials(pe, u, p, r.Header.Get("Authorization"), netutils.GetRequesterIPUntrusted(r))
	if matchingFound {
		//Set the X-Remote-User header
		r.Header.Set("X-Remote-User", u)
	}

	if !matchingFound {
		w.Header().Set("WWW-Authenticate", `Basic realm="Restricted"`)
		w.WriteHeader(401)
		w.Write([]byte("401 - Unauthorized"))
		return errors.New("unauthorized")
	}

	return nil
}

/* Forward Auth */
func (h *ProxyHandler) handleForwardAuth(w http.ResponseWriter, r *http.Request) error {
	return h.Parent.Option.ForwardAuthRouter.HandleAuthProviderRouting(w, r)
}

/* OAuth2 Auth */
func (h *ProxyHandler) handleOAuth2Auth(w http.ResponseWriter, r *http.Request, sep *ProxyEndpoint) error {
	return h.Parent.Option.OAuth2Router.HandleOAuth2AuthFor(w, r, oauth2RuleOptions(sep))
}

// oauth2RuleOptions maps the endpoint's OAuth2 settings (provider id and per rule allow-lists).
func oauth2RuleOptions(sep *ProxyEndpoint) oauth2.RuleOptions {
	if sep == nil || sep.AuthenticationProvider == nil {
		return oauth2.RuleOptions{}
	}
	ap := sep.AuthenticationProvider
	return oauth2.RuleOptions{
		ProviderID: ap.OAuth2ProviderID, AllowedGroups: ap.OAuth2AllowedGroups, AllowedClaims: ap.OAuth2AllowedClaims,
		AllowedEmails: ap.OAuth2AllowedEmails, AllowedEmailDomains: ap.OAuth2AllowedEmailDomains,
	}
}

/* ZorxAuth */
func (h *ProxyHandler) handleZorxAuth(w http.ResponseWriter, r *http.Request, sep *ProxyEndpoint) error {
	// Check ZorxAuth exception rules before applying authentication
	if sep != nil && sep.AuthenticationProvider != nil {
		if zorxAuthExceptionMatchedIP(sep.AuthenticationProvider.ZorxAuthExceptionRules, r, h.Parent.trustedRequesterIP) {
			//Exception rule matched: skip the SSO check, but never forward client supplied identity headers
			if zr := h.Parent.Option.ZorxAuthAgentRouter; zr != nil {
				zr.ScrubIdentityHeaders(r)
			}
			return nil
		}
	}
	return h.Parent.Option.ZorxAuthAgentRouter.HandleAuthRouting(w, r)
}

// zorxAuthExceptionMatched reports whether the request is exempt from ZorxAuth by
// one of the configured exception rules. It takes the rule slice directly so it
// can be exercised without a configured SSO agent.
func zorxAuthExceptionMatched(rules []*ZorxAuthExceptionRule, r *http.Request) bool {
	return zorxAuthExceptionMatchedIP(rules, r, nil)
}

func zorxAuthExceptionMatchedIP(rules []*ZorxAuthExceptionRule, r *http.Request, ipOf func(*http.Request) string) bool {
	if pathForcesAuth(r) {
		return false //a path rule requires authentication for this path
	}
	//Same fail closed rule as the basic auth exceptions: only a canonical path can match a path exception
	requestTarget, pathOK := pathmatch.CanonicalPath(pathmatch.RequestTarget(r))
	for _, rule := range rules {
		if rule == nil {
			continue
		}
		switch rule.RuleType {
		case AuthExceptionType_Paths:
			if !pathOK {
				continue
			}
			if rule.IsRegex {
				//Anchored on both ends: a pattern has to describe the whole path, so "/api/" cannot match "/x/api/y"
				if re := exceptionRegex(rule.PathPattern, false); re != nil && re.MatchString(requestTarget) {
					return true
				}
			} else {
				if pathmatch.CanonicalWithinPrefix(requestTarget, rule.PathPattern, false) {
					return true
				}
			}
		case AuthExceptionType_CIDR:
			var requesterIp string
			if rule.UseTrustedProxy {
				requesterIp = exceptionIP(ipOf, r)
			} else {
				requesterIp = netutils.GetRequesterIPUntrusted(r)
			}
			if requesterIp != "" {
				if requesterIp == rule.CIDR {
					return true
				}
				if netutils.MatchIpWildcard(requesterIp, rule.CIDR) {
					return true
				}
				if netutils.MatchIpCIDR(requesterIp, rule.CIDR) {
					return true
				}
			}
		}
	}
	return false
}

// statusSniffer remembers the status code an auth handler wrote (the handler does the writing; this only observes)
type statusSniffer struct {
	http.ResponseWriter
	status int
}

func (s *statusSniffer) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusSniffer) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusSniffer) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusSniffer) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// exceptionIP resolves the address of a rule that trusts proxy headers
func exceptionIP(ipOf func(*http.Request) string, r *http.Request) string {
	if ipOf != nil {
		return ipOf(r)
	}
	return netutils.GetRequesterIP(r)
}
