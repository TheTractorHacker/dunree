package webserv

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCountFiles(t *testing.T) {
	dir := t.TempDir()
	if n, capped := countFiles(filepath.Join(dir, "missing"), 10); n != 0 || capped {
		t.Fatalf("missing folder: %d %v", n, capped)
	}
	os.MkdirAll(filepath.Join(dir, "sub", "empty"), 0755)
	for _, f := range []string{"index.html", "sub/a.css", "sub/b.js"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if n, capped := countFiles(dir, 10); n != 3 || capped {
		t.Fatalf("got %d %v, want 3 false", n, capped)
	}
	if n, capped := countFiles(dir, 3); n != 3 || capped {
		t.Fatalf("exactly at the limit: %d %v", n, capped)
	}
	if n, capped := countFiles(dir, 2); n != 2 || !capped {
		t.Fatalf("over the limit: %d %v", n, capped)
	}
}
