package tlscert

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/info/logger"
)

// Two certificates may share a name: the compact list gives every certificate all of its names.
func TestListDomainsKeepsSharedNames(t *testing.T) {
	dir := t.TempDir()
	lg, _ := logger.NewFmtLogger()
	m, err := NewManagerWithTmp(filepath.Join(dir, "certs"), filepath.Join(dir, "tmp"), lg)
	if err != nil {
		t.Fatal(err)
	}
	for n, sans := range map[string][]string{"one": {"app.example.com"}, "two": {"app.example.com", "other.example.com"}} {
		if err := m.GenerateSelfSignedCertificate(n+".example.com", sans, n+".pem", n+".key"); err != nil {
			t.Fatal(err)
		}
	}
	w := httptest.NewRecorder()
	m.HandleListDomains(w, httptest.NewRequest("GET", "/api/cert/listdomains?compact=true", nil))
	var got map[string][]string
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err, w.Body.String())
	}
	for _, cert := range []string{"one", "two"} {
		if !slices.Contains(got[cert], "app.example.com") {
			t.Errorf("%s is missing the shared name: %v", cert, got)
		}
	}
}
