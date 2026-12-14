package auth

import (
	"net/http"
	"testing"
	"time"
)

func TestConfirmPassword(t *testing.T) {
	fastPW(t)
	reauthMu.Lock()
	reauthByUser = map[string]*reauthState{}
	reauthMu.Unlock()
	a := newTestAgent(t)
	a.CreateUserAccount("root", "password-1", "")
	fails := 0
	a.OnLoginFailure = func(r *http.Request, u string) { fails++ }
	c := login(t, a, "root", "password-1")
	if c == nil {
		t.Fatal("no session")
	}
	now := time.Now()
	req := func() *http.Request { return reqWith(c, http.MethodPost, "/api/crowdsec/setup/uninstall", nil) }

	if err := a.confirmPasswordAt(reqWith(nil, http.MethodPost, "/x", nil), "password-1", "t", now); err != ErrReauthNoSession {
		t.Fatalf("no session must be refused, got %v", err)
	}
	if err := a.confirmPasswordAt(req(), "", "t", now); err == nil {
		t.Fatal("empty password accepted")
	}
	if err := a.confirmPasswordAt(req(), "password-1", "t", now); err != nil {
		t.Fatalf("right password refused: %v", err)
	}
	// five wrong passwords lock the check, even for the right password, until the window is over
	for i := 0; i < reauthMaxFails; i++ {
		if err := a.confirmPasswordAt(req(), "nope", "t", now); err == nil {
			t.Fatal("wrong password accepted")
		}
	}
	if fails != reauthMaxFails {
		t.Fatalf("auto-ban hook called %d times", fails)
	}
	if err := a.confirmPasswordAt(req(), "password-1", "t", now.Add(time.Minute)); err == nil {
		t.Fatal("locked check accepted the right password")
	}
	if fails != reauthMaxFails {
		t.Fatal("a locked attempt must not count again")
	}
	if err := a.confirmPasswordAt(req(), "password-1", "t", now.Add(reauthWindow+time.Second)); err != nil {
		t.Fatalf("window over, right password refused: %v", err)
	}
	// a success clears earlier failures
	a.confirmPasswordAt(req(), "bad", "t", now.Add(reauthWindow+2*time.Second))
	a.confirmPasswordAt(req(), "password-1", "t", now.Add(reauthWindow+3*time.Second))
	reauthMu.Lock()
	n := len(reauthByUser)
	reauthMu.Unlock()
	if n != 0 {
		t.Fatal("failures kept after a success")
	}
}
