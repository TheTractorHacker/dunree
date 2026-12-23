package logger

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRequestLogHidesSecretsInTheQuery(t *testing.T) {
	for in, want := range map[string]string{
		"/x?token=abc&page=2":           "/x?token=***&page=2",
		"/x?X-Plex-Token=abc":           "/x?X-Plex-Token=***",
		"/cb?code=abc&state=1":          "/cb?code=***&state=1",
		"/a?API_KEY=1&Password=2&q=hi":  "/a?API_KEY=***&Password=***&q=hi",
		"/plain?monkey=banana&empty=":   "/plain?monkey=banana&empty=",
		"/nothing":                      "/nothing",
	} {
		if got := RedactURI(in); got != want {
			t.Errorf("%s -> %s, want %s", in, got, want)
		}
	}
	dir := t.TempDir()
	l, err := NewLogger("t", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.LogHTTPRequest(httptest.NewRequest("GET", "/x?token=SECRET123", nil), "host", 200, "a", "b", "192.0.2.1")
	files, _ := filepath.Glob(filepath.Join(dir, "t*.log"))
	for i := 0; i < 200; i++ {
		b, _ := os.ReadFile(files[0])
		if strings.Contains(string(b), "/x?token=") {
			if strings.Contains(string(b), "SECRET123") {
				t.Fatalf("%s", b)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no log line")
}
