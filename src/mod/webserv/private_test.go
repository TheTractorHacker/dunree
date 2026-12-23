package webserv

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestHiddenFilesAreNeverServedOrListed(t *testing.T) {
	ws, _, _ := newTestWebDAV(t)
	root := t.TempDir()
	ws.option.WebRoot, ws.option.EnableDirectoryListing = root, true
	for _, f := range []string{".env", ".git/config", "a/.secret", "shown.txt", ".well-known/security.txt"} {
		p := filepath.Join(root, "html", f)
		os.MkdirAll(filepath.Dir(p), 0755)
		os.WriteFile(p, []byte("content"), 0644)
	}
	get := func(path string) (int, string) {
		w := httptest.NewRecorder()
		ws.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w.Code, w.Body.String()
	}
	for _, p := range []string{"/.env", "/.git/", "/.git/config", "/a/.secret", "/%2eenv"} {
		if code, _ := get(p); code != http.StatusNotFound {
			t.Errorf("%s: %d", p, code)
		}
	}
	for _, p := range []string{"/shown.txt", "/.well-known/security.txt"} {
		if code, _ := get(p); code != http.StatusOK {
			t.Errorf("%s: %d", p, code)
		}
	}
	if _, body := get("/"); strings.Contains(body, ".env") || strings.Contains(body, ".git") || !strings.Contains(body, "shown.txt") {
		t.Errorf("listing: %s", body)
	}
}

func TestPortHeldByAnotherProgramIsNotReportedAsOurs(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ws, _, _ := newTestWebDAV(t)
	ws.option.Port = strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	ws.option.DisableListenToAllInterface = true
	if err := ws.Start(); err == nil || ws.ListeningOn() != "" || !ws.Wanted() {
		t.Fatalf("err=%v listening=%q", err, ws.ListeningOn())
	}
}

func TestPrivateDefaultsKeepStoredChoices(t *testing.T) {
	ws, _, db := newTestWebDAV(t)
	db.Write("webserv", "dirlist", true)
	ws.UsePrivateDefaults()
	var list, local bool
	db.Read("webserv", "dirlist", &list)
	db.Read("webserv", "disableListenToAllInterface", &local)
	if !list || !local {
		t.Fatalf("dirlist=%v localOnly=%v", list, local)
	}
}
