package dynamicproxy

import (
	"net/http"
	"path/filepath"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/auth/sso/zorxauth"
	"github.com/TheTractorHacker/dunree/mod/database"
	"github.com/TheTractorHacker/dunree/mod/ruleset"
)

func TestConnectionHeaderCannotRemoveHeadersAddedByDunree(t *testing.T) {
	router := isolationRouter(t)
	backend, seen := seenBackend(t, "ok")
	addIsoRule(t, router, "open.invalid", backend, nil)
	w := ask(router, "open.invalid", "/", map[string]string{
		"Connection": "X-Forwarded-Host, X-Mine", "X-Mine": "1", "X-Other": "kept",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("%d", w.Code)
	}
	if got := seen.Header.Get("X-Forwarded-Host"); got != "open.invalid" {
		t.Errorf("the visitor removed the forwarded host: %q", got)
	}
	if seen.Header.Get("X-Mine") != "" || seen.Header.Get("X-Other") != "kept" {
		t.Errorf("hop-by-hop handling: %v", seen.Header)
	}
}

func TestDropClientHopHeadersKeepsUpgrade(t *testing.T) {
	r, _ := http.NewRequest(http.MethodGet, "http://x.invalid/", nil)
	r.Header.Set("Connection", "keep-alive, Upgrade, Remote-User")
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Remote-User", "me")
	dropClientHopHeaders(r)
	if r.Header.Get("Connection") != "keep-alive, Upgrade" || r.Header.Get("Upgrade") != "websocket" || r.Header.Get("Remote-User") != "" {
		t.Errorf("%v", r.Header)
	}
}

// A rules engine "skip sign-in" lets the request through, the sign-in cookie still stays at the proxy
func TestSkippedSignInKeepsTheCookieFromTheBackend(t *testing.T) {
	router := isolationRouter(t)
	backend, seen := seenBackend(t, "ok")
	db, err := database.NewDatabase(filepath.Join(t.TempDir(), "z.db"), database.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	sso := zorxauth.NewAuthRouter(db, nil)
	t.Cleanup(sso.Close)
	router.Option.ZorxAuthAgentRouter = sso
	eng := ruleset.NewMemory()
	router.Option.Rules = eng
	addRule(t, eng, "", "no sign-in here", `http.path == "/hook"`, ruleset.Action{Type: ruleset.ActSkip, Skip: []string{ruleset.SkipAuth}})
	addIsoRule(t, router, "locked.invalid", backend, func(ep *ProxyEndpoint) {
		ep.AuthenticationProvider = &AuthenticationProvider{AuthMethod: AuthMethodZorxAuth}
	})
	w := ask(router, "locked.invalid", "/hook", map[string]string{"Cookie": sso.Options.CookieName + "=secret; app=1"})
	if w.Code != http.StatusOK || seen.Header.Get("Cookie") != "app=1" {
		t.Fatalf("%d, backend got cookie %q", w.Code, seen.Header.Get("Cookie"))
	}
}
