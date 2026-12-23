package zorxauth

import (
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/TheTractorHacker/dunree/mod/wirecompat"
	"net/http"
	"strings"
	"time"
)

//go:embed invalid.html
var invalidHTML []byte

// sessionIsForHost reports whether a per host session may be used on the host of this request.
// Sessions saved by earlier versions name no host and are refused everywhere.
func sessionIsForHost(s *BrowserSession, r *http.Request) bool {
	return s.Host != "" && s.Host == normalizeTargetHost(r.Host)
}

// stripSessionCookie removes the SSO cookie from a request before it goes to the backend, which has
// no use for it and could otherwise replay it. Other cookies are passed on unchanged.
func (ar *AuthRouter) stripSessionCookie(r *http.Request) {
	if ar == nil || ar.Options == nil || ar.Options.CookieName == "" {
		return
	}
	lines := r.Header.Values("Cookie")
	if len(lines) == 0 {
		return
	}
	kept := []string{}
	for _, line := range lines {
		for _, part := range strings.Split(line, ";") {
			part = strings.TrimSpace(part)
			name, _, _ := strings.Cut(part, "=")
			if part == "" || strings.TrimSpace(name) == ar.Options.CookieName {
				continue
			}
			kept = append(kept, part)
		}
	}
	r.Header.Del("Cookie")
	if len(kept) > 0 {
		r.Header.Set("Cookie", strings.Join(kept, "; "))
	}
}

func (ar *AuthRouter) RequestIsAuthenticatedInHost(w http.ResponseWriter, r *http.Request) bool {
	//Check if cookie exists
	cookie, err := r.Cookie(ar.Options.CookieName)
	if err != nil {
		return false
	}

	// Check if session exists in store (or is a valid signed token in shared session mode)
	browserSession, ok := ar.loadBrowserSession(cookie.Value)
	if !ok {
		return false
	}

	if time.Now().After(browserSession.Expiry) {
		ar.cookieIdStore.Delete(cookie.Value)
		return false
	}

	return sessionIsForHost(browserSession, r)
}

func (ar *AuthRouter) RequestIsAuthenticatedInSSO(w http.ResponseWriter, r *http.Request) (bool, string) {
	//Check if cookie exists
	cookie, err := r.Cookie(ar.Options.CookieName)
	if err != nil {
		return false, ""
	}

	gatewaySession, ok := ar.loadGatewaySession(cookie.Value)
	if !ok {
		return false, ""
	}

	// Check if session has expired
	if time.Now().After(gatewaySession.Expiry) {
		username := gatewaySession.Username

		// Delete the expired gateway session
		ar.gatewaySessionStore.Delete(cookie.Value)

		// Clear all browser sessions (cookieIdStore) for this user
		// When the SSO portal session expires, all site-specific sessions should also be invalidated
		ar.cookieIdStore.Range(func(key, value interface{}) bool {
			sessionID, ok := key.(string)
			if !ok {
				return true // continue iteration
			}

			browserSession, ok := value.(*BrowserSession)
			if !ok {
				return true // continue iteration
			}

			// If this browser session belongs to the expired user, delete it
			if browserSession.Username == username {
				ar.cookieIdStore.Delete(sessionID)
			}

			return true // continue iteration
		})

		return false, ""
	}

	return true, gatewaySession.Username
}

// generateSessionToken creates a new random session token
// for browser session cookie. It is different from the validation code
// for SSO callback. See generateValidationCodeForSession() for that instead.
func (ar *AuthRouter) generateSessionToken() string {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		fallback := time.Now().Format("20060102150405.000000000")
		return hex.EncodeToString([]byte(fallback))
	}
	return hex.EncodeToString(buf)
}

// handleSessionSetCallback handles the callback from SSO login with the validation code,
// sets the session cookie (for this domain), and redirects back to the original URL
func (ar *AuthRouter) handleSessionSetCallback(w http.ResponseWriter, r *http.Request) error {
	sessionID := r.URL.Query().Get("session_id")
	if sessionID == "" {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusBadRequest)
		w.Write(invalidHTML)
		return errors.New("missing session_id in callback")
	}

	// Only back to this host: the parameter is whatever the link said ("/" when missing or foreign)
	redirectURL := sameHostRedirect(r.URL.Query().Get("redirect"), r.Host)

	// One-time use validation code (looked up and used up in one step), valid on the host it was minted for only
	username, ok := ar.consumeValidationCode(sessionID, r.Host)
	if !ok {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusUnauthorized)
		w.Write(invalidHTML)
		return errors.New("validation session not found or expired")
	}

	rememberMe := strings.EqualFold(r.URL.Query().Get("remember_me"), "true") || r.URL.Query().Get("remember_me") == "on"
	cookieDuration := ar.Options.CookieDuration
	if rememberMe {
		cookieDuration = ar.Options.CookieDurationRememberMe
	}
	if cookieDuration <= 0 {
		if rememberMe {
			cookieDuration = getDefaultOptions().CookieDurationRememberMe
		} else {
			cookieDuration = getDefaultOptions().CookieDuration
		}
	}

	// Create browser session with expiry time
	expiryTime := time.Now().Add(time.Duration(cookieDuration) * time.Second)
	// Long living session cookie for the browser: a random id, or a signed token in shared session mode
	host := normalizeTargetHost(r.Host)
	browserSessionID := ar.issueBrowserToken(username, host, expiryTime, rememberMe)
	browserSession := &BrowserSession{
		Username: username,
		Expiry:   expiryTime,
		Host:     host,
	}
	ar.cookieIdStore.Store(browserSessionID, browserSession)

	// Set up cleanup timer for when session expires
	if cookieDuration > 0 {
		time.AfterFunc(time.Duration(cookieDuration)*time.Second, func() {
			ar.cookieIdStore.Delete(browserSessionID)
		})
	}

	isSecure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     ar.Options.CookieName,
		Value:    browserSessionID,
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   cookieDuration,
	})

	http.Redirect(w, r, redirectURL, http.StatusSeeOther)
	return errors.New("session callback handled")
}

// isAjaxRequest detects if the request is an AJAX/fetch request
func isAjaxRequest(r *http.Request) bool {
	// Check for X-Requested-With header (common in AJAX libraries)
	if r.Header.Get("X-Requested-With") == "XMLHttpRequest" {
		return true
	}

	// Check if Accept header prefers JSON over HTML
	accept := r.Header.Get("Accept")
	if strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/html") {
		return true
	}

	// Check for Fetch API requests (Sec-Fetch-Mode header)
	if r.Header.Get("Sec-Fetch-Mode") == "cors" {
		return true
	}

	return false
}

// AuthMethodValue is the X-Auth-Method sent upstream. Upstreams compare it exactly, so it stays
// "zoraxy_sso" while the legacy names are on and is "dunree_sso" once they are off (plan row 48).
func AuthMethodValue() string {
	if wirecompat.EmitLegacy() {
		return "zoraxy_sso" // legacy-compat
	}
	return "dunree_sso"
}

// identityHeaders are the request headers setAuthHeaders writes for the upstream
var identityHeaders = []string{"X-Auth-Method", "Remote-User", "Remote-Name", "Remote-Email", "Remote-Groups"}

// ScrubIdentityHeaders removes the identity headers a client could have supplied. It is used for requests
// that skip the SSO check through an exception rule, so the upstream never mistakes a forged header
// for an authenticated identity.
func (ar *AuthRouter) ScrubIdentityHeaders(r *http.Request) {
	if r == nil {
		return
	}
	for _, h := range identityHeaders {
		r.Header.Del(h)
	}
	ar.stripSessionCookie(r)
}

// setAuthHeaders sets the authentication headers to be passed to the backend service after successful authentication
func (ar *AuthRouter) setAuthHeaders(r *http.Request, user *User) {
	r.Header.Set("X-Auth-Method", AuthMethodValue())
	r.Header.Set("Remote-User", user.Username) //Authelia compatibility
	r.Header.Set("Remote-Name", user.Username) //Authelia compatibility
	r.Header.Del("Remote-Groups")
	if user.Email != "" {
		r.Header.Set("Remote-Email", user.Email) //Authelia compatibility
	} else {
		r.Header.Del("Remote-Email")
	}
}

// buildLoginRedirectURL returns the absolute SSO login URL for an unauthenticated request.
// Host-only SSORedirectURL values are normalized so they are never treated as relative paths.
func (ar *AuthRouter) buildLoginRedirectURL(r *http.Request) (string, error) {
	if ar.Options.SSORedirectURL == "" {
		return "", errors.New("SSO Redirect URL is not set")
	}

	scheme := requestScheme(r)
	ssoBase, err := ensureAbsoluteHTTPURL(ar.Options.SSORedirectURL, scheme)
	if err != nil {
		return "", errors.New("SSO Redirect URL is invalid: " + err.Error())
	}
	if ssoRedirectWouldLoop(ssoBase, r) {
		return "", errors.New("SSO Redirect URL resolves to the same host as the protected request")
	}

	originalURL := buildOriginalRequestURL(r)
	return buildSSOAuthRedirect(ssoBase, originalURL)
}

// HandleAuthRouting handles the routing for ZorxAuth authentication provider.
// It checks if the request is authenticated in the current site, if not, it redirects to the SSO login page
func (ar *AuthRouter) HandleAuthRouting(w http.ResponseWriter, r *http.Request) error {
	if strings.TrimRight(r.URL.Path, "/") == strings.TrimRight(ar.Options.SSOSessionSetURL, "/") {
		// This is the callback endpoint for SSO session set so a cookie with the target domain can be set here.
		// After setting the cookie, it will redirect back to the original URL specified in the "redirect" query parameter.
		return ar.handleSessionSetCallback(w, r)
	}

	if !ar.RequestIsAuthenticatedInHost(w, r) {
		// Not authenticated in the current site
		redirectURL, err := ar.buildLoginRedirectURL(r)
		if err != nil {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusInternalServerError)
			w.Write(invalidHTML)
			return err
		}

		// For AJAX requests, return 401 with JSON instead of redirecting
		// This avoids CORS issues with cross-origin redirects
		if isAjaxRequest(r) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"error":       "Session expired",
				"redirectUrl": redirectURL,
				"requireAuth": true,
			})
			return errors.New("Unauthenticated, AJAX request returned 401")
		}

		// For regular browser requests, redirect to SSO login page
		http.Redirect(w, r, redirectURL, http.StatusTemporaryRedirect)
		return errors.New("Unauthenticated, redirecting to SSO login page")
	}

	user, err := ar.GetUserFromRequest(w, r)
	if err != nil {
		// Session exists as cookie but no longer valid in store.
		http.SetCookie(w, &http.Cookie{
			Name:     ar.Options.CookieName,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			MaxAge:   -1,
		})

		redirectURL, buildErr := ar.buildLoginRedirectURL(r)
		if buildErr != nil {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusInternalServerError)
			w.Write(invalidHTML)
			return buildErr
		}

		// For AJAX requests, return 401 with JSON instead of redirecting
		if isAjaxRequest(r) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"error":       "Session expired",
				"redirectUrl": redirectURL,
				"requireAuth": true,
			})
			return errors.New("Invalid session, AJAX request returned 401")
		}

		// For regular browser requests, redirect to SSO login page
		http.Redirect(w, r, redirectURL, http.StatusTemporaryRedirect)
		return errors.New("Invalid session, redirecting to SSO login page")
	}

	// The allowed-host list counts on every request, so taking access away works at once
	if !ar.ValidateUserAccessToHost(user.Username, normalizeTargetHost(r.Host)) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		w.Write(noAccessHTML)
		return errors.New("user is not allowed on this host")
	}
	ar.stripSessionCookie(r)

	// Authenticated, set the auth headers and continue to proxy the request to the backend service
	ar.setAuthHeaders(r, user)
	return nil
}
