package zorxauth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// hostCookie runs the real session-set callback on host and returns the cookie it set
func hostCookie(t *testing.T, ar *AuthRouter, host, username string) *http.Cookie {
	t.Helper()
	code := ar.generateValidationCodeForSession(username, host)
	rec := httptest.NewRecorder()
	ar.handleSessionSetCallback(rec, httptest.NewRequest(http.MethodGet, "http://"+host+"/.auth?session_id="+code, nil))
	for _, c := range rec.Result().Cookies() {
		if c.Name == ar.Options.CookieName {
			return c
		}
	}
	t.Fatalf("no session cookie on %s: %d", host, rec.Code)
	return nil
}

func siteRequest(host string, c *http.Cookie) (*httptest.ResponseRecorder, *http.Request) {
	r := httptest.NewRequest(http.MethodGet, "http://"+host+"/private", nil)
	r.Header.Set("Cookie", "theme=dark; "+c.Name+"="+c.Value+"; app=1")
	return httptest.NewRecorder(), r
}

func TestSiteSessionIsBoundToItsHostAndAllowedHosts(t *testing.T) {
	for _, shared := range []bool{false, true} {
		ar, _ := newTestGateway(t)
		if shared {
			ar.SetSharedSessionKey([]byte("a-shared-key-for-the-test"))
		}
		user := &User{ID: "alice-id", Username: "alice", AllowedHosts: []string{"a.example.com"}}
		if err := ar.Database.Write(DB_USERS_TABLE, ar.userDbKey("alice"), user); err != nil {
			t.Fatal(err)
		}
		cookie := hostCookie(t, ar, "a.example.com", "alice")

		w, r := siteRequest("A.Example.com.:443", cookie)
		if err := ar.HandleAuthRouting(w, r); err != nil {
			t.Fatalf("shared=%v: own site refused: %v", shared, err)
		}
		if got := r.Header.Get("Cookie"); got != "theme=dark; app=1" {
			t.Errorf("shared=%v: the backend gets %q, the SSO cookie must be gone", shared, got)
		}

		w, r = siteRequest("b.example.com", cookie)
		if err := ar.HandleAuthRouting(w, r); err == nil || r.Header.Get("Remote-User") != "" {
			t.Errorf("shared=%v: the cookie of one site opened another", shared)
		}

		user.AllowedHosts = []string{"other.example.com"}
		if err := ar.Database.Write(DB_USERS_TABLE, ar.userDbKey("alice"), user); err != nil {
			t.Fatal(err)
		}
		w, r = siteRequest("a.example.com", cookie)
		if err := ar.HandleAuthRouting(w, r); err == nil || w.Code != http.StatusForbidden {
			t.Errorf("shared=%v: removed access still works: %d %v", shared, w.Code, err)
		}
	}
}

func TestSessionWithoutAHostIsRefused(t *testing.T) {
	ar, _ := newTestGateway(t)
	ar.cookieIdStore.Store("old", &BrowserSession{Username: "alice", Expiry: farFuture()})
	_, r := siteRequest("a.example.com", &http.Cookie{Name: ar.Options.CookieName, Value: "old"})
	if ar.RequestIsAuthenticatedInHost(nil, r) {
		t.Error("a session of an earlier version names no host and must be renewed")
	}
}

func TestExceptionPathsDoNotForwardTheSessionCookie(t *testing.T) {
	ar, _ := newTestGateway(t)
	_, r := siteRequest("a.example.com", &http.Cookie{Name: ar.Options.CookieName, Value: "secret"})
	ar.ScrubIdentityHeaders(r)
	if got := r.Header.Get("Cookie"); got != "theme=dark; app=1" {
		t.Errorf("cookie header %q", got)
	}
}

func TestRestrictedUserGetsOneAnswerForEveryOtherAddress(t *testing.T) {
	ar, gs := newTestGateway(t)
	answer := func(redirect string) string {
		req := loginRequest(t, ar, redirect)
		user := &User{ID: "alice-id", Username: "alice", PasswordHash: hashPassword("pw"), AllowedHosts: []string{"mine.example.com"}}
		if err := ar.Database.Write(DB_USERS_TABLE, ar.userDbKey("alice"), user); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		gs.handleLogin(rec, req)
		return http.StatusText(rec.Code) + " " + rec.Body.String()
	}
	protected, unknown := answer("https://app.example.com/"), answer("https://nothing-here.example.org/")
	if protected != unknown {
		t.Errorf("protected: %s, unknown: %s", protected, unknown)
	}
}

func farFuture() time.Time { return time.Now().Add(time.Hour) }
