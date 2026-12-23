package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/auth"
	db "github.com/TheTractorHacker/dunree/mod/database"
	"github.com/TheTractorHacker/dunree/mod/info/logger"
)

// A ".." sent encoded must not turn a public prefix into a way past the login
func TestPublicPrefixesDoNotReachPagesBehindLogin(t *testing.T) {
	served := false
	h := FSHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served = true }))
	for _, p := range []string{"/script/..%2findex.html", "/img/public/..%2f..%2findex.html", "/locales/..%2fcomponents%2fstatus.html", "/script/..%5cindex.html", "/script/..%2fmain.css"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, p, nil))
		if w.Code != http.StatusNotFound || served {
			t.Errorf("%s: %d served=%v", p, w.Code, served)
		}
	}
}

func TestCertificateRequestByGetChangesNothing(t *testing.T) {
	w := httptest.NewRecorder()
	//no router exists here: the old handler reached for it at once
	AcmeCheckAndHandleRenewCertificate(w, httptest.NewRequest(http.MethodGet, "/api/acme/obtainCert", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("%d", w.Code)
	}
	var out map[string]string
	w = httptest.NewRecorder()
	AcmeCheckAndHandleRenewCertificate(w, httptest.NewRequest(http.MethodPost, "/api/acme/obtainCert", nil))
	if json.Unmarshal(w.Body.Bytes(), &out) != nil || out["error"] == "" {
		t.Fatalf("empty POST: %s", w.Body.String())
	}
}

func TestAnonymousVisitorsLearnNeitherVersionNorAccountCount(t *testing.T) {
	sd, err := db.NewDatabase(filepath.Join(t.TempDir(), "sys"), db.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	lg, _ := logger.NewFmtLogger()
	oldAgent, oldReq, oldProfile := authAgent, requireAuth, auth.ProfileAdmin
	t.Cleanup(func() { authAgent, requireAuth, auth.ProfileAdmin = oldAgent, oldReq, oldProfile; sd.Close() })
	auth.ProfileAdmin = auth.PasswordProfile{MemoryKiB: 64, Time: 1, Threads: 1}
	authAgent = auth.NewAuthenticationAgent("t", []byte("0123456789abcdef0123456789abcdef"), sd, false, lg, nil)
	requireAuth = true
	authAgent.CreateUserAccount("root", "password-1", "")
	authAgent.CreateUserAccount("second", "password-2", "")

	mux := http.NewServeMux()
	RegisterAuthAPIs(true, mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/auth/userCount", nil))
	if w.Body.String() != "1" {
		t.Errorf("userCount = %s", w.Body.String())
	}
	w = httptest.NewRecorder()
	HandleDunreeInfo(w, httptest.NewRequest(http.MethodGet, "/api/info/x", nil))
	if strings.Contains(w.Body.String(), PRODUCT_VERSION) || strings.Contains(w.Body.String(), COMPAT_VERSION) {
		t.Errorf("anonymous info: %s", w.Body.String())
	}
}

func TestPlainControlPanelIsWarnedAbout(t *testing.T) {
	if plainAdminWarning(":8000") == "" || plainAdminWarning("127.0.0.1:8000") != "" {
		t.Fatal("start-up warning")
	}
	page, err := webres.ReadFile("web/login.html")
	if err != nil || !strings.Contains(string(page), `id="lgPlainHttp"`) {
		t.Fatal("the login page does not warn", err)
	}
}
