package main

import (
	"io/fs"
	"mime"
	"path"
	"strings"
	"testing"
)

// Every extension that is embedded in the admin interface has an explicit content type (nosniff needs it right),
// and the scripts and style sheets are really the types a browser accepts.
func TestEmbeddedAssetsHaveExplicitTypes(t *testing.T) {
	seen := map[string]string{}
	err := fs.WalkDir(webres, "web", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		ext := strings.ToLower(path.Ext(p))
		if _, ok := seen[ext]; !ok {
			seen[ext] = p
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for ext, example := range seen {
		want, ok := adminMIMETypes[ext]
		if !ok {
			t.Errorf("extension %q (for example %s) has no explicit content type in adminMIMETypes", ext, example)
			continue
		}
		if got := mime.TypeByExtension(ext); got != want {
			t.Errorf("extension %q: mime package says %q, want %q", ext, got, want)
		}
	}
	for ext, prefix := range map[string]string{".js": "text/javascript", ".css": "text/css", ".html": "text/html", ".svg": "image/svg+xml", ".json": "application/json", ".webmanifest": "application/manifest+json", ".woff2": "font/woff2", ".png": "image/png"} {
		if !strings.HasPrefix(mime.TypeByExtension(ext), prefix) {
			t.Errorf("%s is served as %q, want %s", ext, mime.TypeByExtension(ext), prefix)
		}
	}
}
