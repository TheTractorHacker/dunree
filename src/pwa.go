package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

/*
	pwa.go

	Phone mode: the web app manifest, the service worker and the offline page.

	These three files are readable without a login on purpose (a browser fetches the manifest and the
	service worker without the session cookie in some cases, and a redirect to the login page would make a
	service worker registration fail). They hold no per-user data and no {{...}} token. The list is exact
	match, never a prefix.

	The service worker file carries one token, __DUNREE_BUILD__, replaced here with the version plus a hash
	of the embedded web folder, so every build (also the ones that share a version number) gets its own cache.
*/

const pwaBuildToken = "__DUNREE_BUILD__"

type pwaFile struct {
	file         string
	contentType  string
	cacheControl string
	extra        map[string]string
}

var pwaFiles = map[string]pwaFile{
	"/manifest.webmanifest": {"manifest.webmanifest", "application/manifest+json; charset=utf-8", "no-cache", nil},
	"/sw.js":                {"sw.js", "text/javascript; charset=utf-8", "no-cache, max-age=0", map[string]string{"Service-Worker-Allowed": "/"}},
	"/offline.html":         {"offline.html", "text/html; charset=utf-8", "no-cache", nil},
}

// isPWAPath reports whether the request path is one of the exact public phone-mode files.
func isPWAPath(p string) bool {
	_, ok := pwaFiles[p]
	return ok
}

var (
	pwaBuildOnce  sync.Once
	pwaBuildValue string
)

// pwaTreeHash is the first 12 hex characters of a SHA-256 over the embedded web folder (sorted paths and contents).
func pwaTreeHash() string { return hashTree(webres, "web") }

func hashTree(fsys fs.FS, root string) string {
	h := sha256.New()
	var paths []string
	fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			paths = append(paths, p)
		}
		return nil
	})
	sort.Strings(paths)
	for _, p := range paths {
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			continue
		}
		h.Write([]byte(p))
		h.Write([]byte{0})
		h.Write(b)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// pwaDiskStamp is the newest modification time of the files in web/ (development builds, so a hot reload changes the build).
func pwaDiskStamp() string {
	var newest int64
	filepath.WalkDir("web/", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, e := d.Info(); e == nil && info.ModTime().UnixNano() > newest {
			newest = info.ModTime().UnixNano()
		}
		return nil
	})
	return strconv.FormatInt(newest/1e6, 36)
}

// pwaBuildID is the value that replaces the build token: a version and a hash, nothing else.
func pwaBuildID() string {
	if *development_build {
		if _, err := os.Stat("web"); err == nil {
			return PRODUCT_VERSION + "-dev" + pwaDiskStamp()
		}
	}
	pwaBuildOnce.Do(func() { pwaBuildValue = PRODUCT_VERSION + "-" + pwaTreeHash() })
	return pwaBuildValue
}

func readPWASource(name string) ([]byte, error) {
	if *development_build {
		if b, err := os.ReadFile(filepath.Join("web", name)); err == nil {
			return b, nil
		}
	}
	return webres.ReadFile("web/" + name)
}

// servePWAFile answers GET and HEAD for one of the public phone-mode files.
func servePWAFile(w http.ResponseWriter, r *http.Request, urlPath string) {
	spec, ok := pwaFiles[urlPath]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	content, err := readPWASource(spec.file)
	if err != nil {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	if spec.file == "sw.js" {
		content = []byte(strings.ReplaceAll(string(content), pwaBuildToken, pwaBuildID()))
	}
	h := w.Header()
	h.Set("Content-Type", spec.contentType)
	h.Set("Cache-Control", spec.cacheControl)
	h.Set("X-Content-Type-Options", "nosniff")
	for k, v := range spec.extra {
		h.Set(k, v)
	}
	h.Set("Content-Length", strconv.Itoa(len(content)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		w.Write(content)
	}
}
