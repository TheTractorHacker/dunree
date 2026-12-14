package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheTractorHacker/dunree/mod/auth"
	"github.com/TheTractorHacker/dunree/mod/crowdsec"
	db "github.com/TheTractorHacker/dunree/mod/database"
	"github.com/TheTractorHacker/dunree/mod/info/logger"
)

type apiFakeRunner struct {
	mu        sync.Mutex
	installed bool
	listen    string
	calls     []string
}

func (f *apiFakeRunner) LookPath(n string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.installed && (n == "crowdsec" || n == "cscli") {
		return "/usr/bin/" + n, nil
	}
	return "", errors.New("not found")
}

func (f *apiFakeRunner) Run(ctx context.Context, env []string, name string, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cmd := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, cmd)
	switch {
	case strings.HasPrefix(cmd, "apt-get remove"), strings.HasPrefix(cmd, "apt-get purge"):
		f.installed = false
	case strings.HasPrefix(cmd, "cscli config show"):
		return f.listen, nil
	case strings.HasPrefix(cmd, "cscli bouncers list"):
		return "null", nil
	case strings.HasPrefix(cmd, "cscli bouncers add"):
		return csAPIKey + "\n", nil
	}
	return "", nil
}

func (f *apiFakeRunner) ran(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func waitSetup(t *testing.T) crowdsec.SetupStatus {
	t.Helper()
	crowdsecSetup.Wait()
	return crowdsecSetup.Status()
}

func setupReq(h http.HandlerFunc, cookie *http.Cookie, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = "198.51.100.1:1234"
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h(w, r)
	return w
}

func TestCrowdSecSetupAPI(t *testing.T) {
	lapi := crowdsecTestSetup(t)
	u, _ := url.Parse(lapi.URL)
	fr := &apiFakeRunner{installed: true, listen: u.Host}
	crowdsecSetup = crowdsec.NewSetup(crowdsecMgr, crowdsec.SetupDeps{Runner: fr, GOOS: "linux", Geteuid: func() int { return 0 },
		OSRelease: func() (string, error) { return "ID=debian\n", nil }, Hostname: func() (string, error) { return "proxy1", nil },
		WaitFor: time.Second, PollEvery: 10 * time.Millisecond, RemoveAll: func(string) error { return nil }})
	t.Cleanup(func() { crowdsecSetup = nil })

	oldAuth := authAgent
	oldProfile := auth.ProfileAdmin
	auth.ProfileAdmin = auth.PasswordProfile{MemoryKiB: 64, Time: 1, Threads: 1}
	lg, _ := logger.NewFmtLogger()
	adb, err := db.NewDatabase(filepath.Join(t.TempDir(), "auth"), db.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	authAgent = auth.NewAuthenticationAgent("t", []byte("0123456789abcdef0123456789abcdef"), adb, false, lg, nil)
	authAgent.CreateUserAccount("root", "password-1", "")
	t.Cleanup(func() { authAgent, auth.ProfileAdmin = oldAuth, oldProfile; adb.Close() })
	lr := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(url.Values{"username": {"root"}, "password": {"password-1"}}.Encode()))
	lr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	lw := httptest.NewRecorder()
	authAgent.HandleLogin(lw, lr)
	var cookie *http.Cookie
	for _, c := range lw.Result().Cookies() {
		if c.Name == authAgent.SessionName && c.Value != "" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("no session")
	}

	// detect
	var d crowdsec.SetupDetect
	if err := json.Unmarshal([]byte(csGet(HandleCrowdSecSetupDetect)), &d); err != nil || !d.CanStart || !d.CanUninstall || !d.Installed || d.Enabled {
		t.Fatalf("detect %+v %v", d, err)
	}

	// start needs the confirmation, GET is refused
	if w := httptest.NewRecorder(); true {
		HandleCrowdSecSetupStart(w, httptest.NewRequest(http.MethodGet, "/x", nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("start must be POST only: %d", w.Code)
		}
	}
	if w := setupReq(HandleCrowdSecSetupStart, cookie, url.Values{"mode": {"log"}}); !strings.Contains(w.Body.String(), "confirmation") {
		t.Fatalf("started without confirmation: %s", w.Body.String())
	}
	if w := setupReq(HandleCrowdSecSetupStart, cookie, url.Values{"mode": {"nuke"}, "confirm": {"true"}}); !strings.Contains(w.Body.String(), "error") {
		t.Fatalf("bad mode accepted: %s", w.Body.String())
	}
	w := setupReq(HandleCrowdSecSetupStart, cookie, url.Values{"mode": {"enforce"}, "confirm": {"true"}})
	if strings.Contains(w.Body.String(), "error") {
		t.Fatal(w.Body.String())
	}
	st := waitSetup(t)
	if st.State != crowdsec.RunDone {
		t.Fatalf("%+v", st)
	}
	if !crowdsecMgr.Active() || crowdsecMgr.Settings().Mode != crowdsec.ModeEnforce || !crowdsecMgr.KeySet() {
		t.Fatal("not connected")
	}
	out := csGet(HandleCrowdSecSetupStatus) + csGet(HandleCrowdSecGet) + csGet(HandleCrowdSecSetupDetect)
	if strings.Contains(out, csAPIKey) {
		t.Fatal("the key is in an API answer")
	}

	// uninstall: every gate in turn
	phrase := "Remove   CrowdSec "
	for name, form := range map[string]url.Values{
		"no phrase":    {"password": {"password-1"}},
		"wrong phrase": {"confirmtext": {"yes"}, "password": {"password-1"}},
		"no password":  {"confirmtext": {phrase}},
		"bad password": {"confirmtext": {phrase}, "password": {"nope"}},
	} {
		if w := setupReq(HandleCrowdSecSetupUninstall, cookie, form); !strings.Contains(w.Body.String(), "error") {
			t.Errorf("%s: accepted: %s", name, w.Body.String())
		}
	}
	if w := setupReq(HandleCrowdSecSetupUninstall, nil, url.Values{"confirmtext": {phrase}, "password": {"password-1"}}); !strings.Contains(w.Body.String(), "error") {
		t.Errorf("without a session: %s", w.Body.String())
	}
	if fr.ran("apt-get") || !fr.installed {
		t.Fatalf("a refused request removed software: %v", fr.calls)
	}
	if w := setupReq(HandleCrowdSecSetupUninstall, cookie, url.Values{"confirmtext": {phrase}, "password": {"password-1"}, "purge": {"true"}}); strings.Contains(w.Body.String(), "error") {
		t.Fatal(w.Body.String())
	}
	st = waitSetup(t)
	if st.State != crowdsec.RunDone || st.Kind != "uninstall" || !st.Purge || fr.installed || !fr.ran("apt-get purge -y crowdsec") || crowdsecMgr.Active() {
		t.Fatalf("%+v calls %v", st, fr.calls)
	}

	// undo is its own, cheap endpoint
	if w := setupReq(HandleCrowdSecSetupUndo, cookie, url.Values{}); !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatal(w.Body.String())
	}
}
