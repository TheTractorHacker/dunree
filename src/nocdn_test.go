package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// thirdPartyCDN matches an address on a public CDN or font host. Pages that are shown to the visitors of a
// proxied site, and the admin pages, must load every script, style and font from the binary itself: a CDN link
// is a supply chain risk (no integrity check) and it tells the CDN the address of every visitor.
var thirdPartyCDN = regexp.MustCompile(`(?i)https?://(?:[a-z0-9.-]+\.)?(code\.jquery\.com|cdnjs\.cloudflare\.com|fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr\.net|unpkg\.com)\b`)

func TestShippedHTMLLoadsNothingFromThirdPartyCDNs(t *testing.T) {
	roots := []string{"web", filepath.Join("mod", "dynamicproxy", "templates")}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				// Unreferenced upstream Semantic UI component sources (site.css imports a Google font); the
				// admin pages load script/semantic/semantic(.min).css, which has no external import.
				if filepath.ToSlash(p) == "web/script/semantic/components" {
					return filepath.SkipDir
				}
				return nil
			}
			ext := strings.ToLower(filepath.Ext(p))
			if ext != ".html" && ext != ".htm" && ext != ".css" {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for i, line := range strings.Split(string(b), "\n") {
				if m := thirdPartyCDN.FindString(line); m != "" {
					t.Errorf("%s:%d loads from a third-party CDN (%s); bundle the asset under web/script instead", p, i+1, m)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
