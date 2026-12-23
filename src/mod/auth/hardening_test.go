package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tryLogin(a *AuthAgent, addr, user, pw string) string {
	form := url.Values{"username": {user}, "password": {pw}}
	r := reqWith(nil, http.MethodPost, "/api/auth/login", form)
	r.RemoteAddr = addr
	w := httptest.NewRecorder()
	a.HandleLogin(w, r)
	return w.Body.String()
}

func TestPasswordGuessingIsSlowedWithoutAnySetting(t *testing.T) {
	fastPW(t)
	a := newTestAgent(t)
	now := time.Now()
	a.nowFn = func() time.Time { return now }
	a.CreateUserAccount("admin", "right-password", "")
	for i := 0; i < loginIPFailures; i++ {
		tryLogin(a, "203.0.113.9:1", "admin", "wrong")
	}
	if got := tryLogin(a, "203.0.113.9:2", "admin", "right-password"); !strings.Contains(got, TooManyLoginsMessage) {
		t.Fatalf("guessing address still served: %s", got)
	}
	if got := tryLogin(a, "198.51.100.7:1", "admin", "right-password"); got != `"OK"` {
		t.Fatalf("another address: %s", got)
	}
	now = now.Add(loginFirstWait + time.Second)
	if got := tryLogin(a, "203.0.113.9:3", "admin", "right-password"); got != `"OK"` {
		t.Fatalf("after the wait: %s", got)
	}
}

// Guessing spread over many addresses closes the account to strangers, not to the address its owner uses
func TestSpreadGuessingDoesNotLockOutTheOwner(t *testing.T) {
	fastPW(t)
	a := newTestAgent(t)
	a.CreateUserAccount("admin", "right-password", "")
	tryLogin(a, "192.0.2.1:1", "admin", "right-password")
	for i := 0; i < loginUserFailures; i++ {
		tryLogin(a, "203.0.113."+string(rune('0'+i/10))+string(rune('0'+i%10))+":1", "admin", "wrong")
	}
	if got := tryLogin(a, "203.0.114.1:1", "admin", "right-password"); !strings.Contains(got, TooManyLoginsMessage) {
		t.Fatalf("new address still allowed: %s", got)
	}
	if got := tryLogin(a, "192.0.2.1:2", "admin", "right-password"); got != `"OK"` {
		t.Fatalf("the owner: %s", got)
	}
}

func TestLongAndMultilineNamesStayOutOfTheTrail(t *testing.T) {
	fastPW(t)
	a := newTestAgent(t)
	path := filepath.Join(t.TempDir(), "auth_audit.log")
	a.SetAuditFile(path)
	a.CreateUserAccount("admin", "right-password", "")
	tryLogin(a, "192.0.2.1:1", "admin", "right-password")
	for i := 0; i < 5; i++ {
		tryLogin(a, "203.0.113.9:1", strings.Repeat("x", 40000), "wrong")
		tryLogin(a, "203.0.113.9:1", strings.Repeat("x", 1<<20), "wrong")
	}
	for i := 0; i < 500; i++ {
		a.Audit("nobody", "login.failed", "nobody", "203.0.113.9", "")
	}
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), `"Event":"login"`) || strings.Contains(string(b), "xxxxxxxx") {
		t.Fatalf("trail: %d bytes, %v", len(b), err)
	}
	found := false
	for _, e := range a.RecentAudit() {
		found = found || e.Event == "login"
	}
	if !found {
		t.Fatal("failures pushed the successful login out of the recent list")
	}
	if got := logName("a\nroot logged in.\r" + strings.Repeat("y", 500)); strings.ContainsAny(got, "\r\n") || len(got) > 80 {
		t.Fatalf("log name %q", got)
	}
}

// An unknown name costs a password check like a known one
func TestUnknownNameCostsAPasswordCheck(t *testing.T) {
	a := newTestAgent(t)
	a.CreateUserAccount("admin", "right-password", "")
	dummyHash()
	took := func(user string) time.Duration {
		start := time.Now()
		for i := 0; i < 3; i++ {
			a.ValidateUsernameAndPassword(user, "wrong")
		}
		return time.Since(start)
	}
	known, unknown := took("admin"), took("nosuchuser")
	if unknown < known/3 {
		t.Fatalf("unknown %v, known %v", unknown, known)
	}
}

func TestSignOutEndsTheSessionOnTheServer(t *testing.T) {
	fastPW(t)
	a := newTestAgent(t)
	a.CreateUserAccount("admin", "right-password", "")
	c := login(t, a, "admin", "right-password")
	other := login(t, a, "admin", "right-password")

	w := httptest.NewRecorder()
	a.HandleLogout(w, reqWith(c, http.MethodGet, "/api/auth/logout", nil))
	if w.Code != http.StatusMethodNotAllowed || !a.CheckAuth(reqWith(c, "GET", "/", nil)) {
		t.Fatalf("GET signed out: %d", w.Code)
	}
	a.HandleLogout(httptest.NewRecorder(), reqWith(c, http.MethodPost, "/api/auth/logout", nil))
	if a.CheckAuth(reqWith(c, "GET", "/", nil)) {
		t.Fatal("a copy of the signed out cookie still works")
	}
	if !a.CheckAuth(reqWith(other, "GET", "/", nil)) {
		t.Fatal("the other session ended too")
	}
	a.revoked.m = nil //a restart reads the list from the database
	if a.CheckAuth(reqWith(c, "GET", "/", nil)) {
		t.Fatal("works again after a restart")
	}
}

func TestViewerCannotProbePortsOrObtainCertificates(t *testing.T) {
	if ViewerAllowed(http.MethodGet, "/api/tools/portcheck") {
		t.Error("portcheck open to viewers")
	}
	if !WriteMethodRequired("/api/acme/obtainCert") {
		t.Error("obtainCert answers GET")
	}
}
