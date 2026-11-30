package main

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/webuitls"
)

func withTrustCert(t *testing.T) *webuitls.CertInfo {
	t.Helper()
	old := webUICertInfo
	mode := *webUITLSMode
	dir := filepath.Join(t.TempDir(), "webui")
	ci, err := webuitls.EnsureCert(dir, webuitls.ModeAuto)
	if err != nil {
		t.Fatal(err)
	}
	webUICertInfo = ci
	*webUITLSMode = "auto"
	t.Cleanup(func() { webUICertInfo = old; *webUITLSMode = mode })
	return ci
}

func TestWebUICADownloadFormats(t *testing.T) {
	ci := withTrustCert(t)
	want := map[string]string{
		"crt":          "application/x-x509-ca-cert",
		"cer":          "application/x-x509-ca-cert",
		"pem":          "application/x-pem-file",
		"mobileconfig": "application/x-apple-aspen-config",
	}
	for f, mime := range want {
		w := httptest.NewRecorder()
		HandleWebUICA(w, httptest.NewRequest(http.MethodGet, "/api/webui/ca?format="+f, nil))
		if w.Code != 200 || w.Header().Get("Content-Type") != mime {
			t.Fatalf("%s: %d %q", f, w.Code, w.Header().Get("Content-Type"))
		}
		if !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
			t.Errorf("%s: not an attachment", f)
		}
		body := w.Body.String()
		if strings.Contains(body, "PRIVATE KEY") {
			t.Fatalf("%s: a private key was served", f)
		}
	}
	w := httptest.NewRecorder()
	HandleWebUICA(w, httptest.NewRequest(http.MethodGet, "/api/webui/ca?format=pem", nil))
	if b, _ := pem.Decode(w.Body.Bytes()); b == nil || string(b.Bytes) != string(ci.CA.Cert.Raw) {
		t.Error("pem is not the CA certificate")
	}
	w = httptest.NewRecorder()
	HandleWebUICA(w, httptest.NewRequest(http.MethodGet, "/api/webui/ca?format=../../etc/passwd", nil))
	if w.Code != http.StatusBadRequest {
		t.Errorf("unknown format: %d", w.Code)
	}
	w = httptest.NewRecorder()
	HandleWebUICA(w, httptest.NewRequest(http.MethodPost, "/api/webui/ca", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", w.Code)
	}
}

func TestWebUITrustInfoAndNoCA(t *testing.T) {
	ci := withTrustCert(t)
	info := webUITrust()
	if !info.HasCA || info.CAFingerprint != ci.CA.Fingerprint() || len(info.Addresses) == 0 {
		t.Fatalf("%+v", info)
	}
	// custom / plain HTTP: no CA, the download answers 404
	webUICertInfo = nil
	if webUITrust().HasCA {
		t.Error("no CA expected")
	}
	w := httptest.NewRecorder()
	HandleWebUICA(w, httptest.NewRequest(http.MethodGet, "/api/webui/ca", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("want 404, got %d", w.Code)
	}
}

func TestFloatingIPForCert(t *testing.T) {
	dir := t.TempDir()
	if floatingIPForCert(dir) != nil {
		t.Fatal("none expected")
	}
	os.MkdirAll(filepath.Join(dir, "ha"), 0o700)
	os.WriteFile(filepath.Join(dir, "ha", "vip.json"), []byte(`{"vip":"10.1.0.9/24"}`), 0o600)
	if ips := floatingIPForCert(dir); len(ips) != 1 || ips[0].String() != "10.1.0.9" {
		t.Fatalf("%v", ips)
	}
}
