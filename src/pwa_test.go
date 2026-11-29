package main

import (
	"bytes"
	"encoding/json"
	"image/png"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/TheTractorHacker/dunree/mod/auth"
	db "github.com/TheTractorHacker/dunree/mod/database"
	"github.com/TheTractorHacker/dunree/mod/info/logger"
)

/*
	Phone mode (pwa.go, web/sw.js, web/manifest.webmanifest, web/offline.html):
	the three files are public and exact-match, carry the right headers, hold no per-user data, and the
	service worker never touches the API or a page.
*/

func pwaHandler(t *testing.T) http.Handler {
	t.Helper()
	oldAuth, oldAgent := requireAuth, authAgent
	t.Cleanup(func() { requireAuth, authAgent = oldAuth, oldAgent })
	sd, err := db.NewDatabase(filepath.Join(t.TempDir(), "authdb"), db.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sd.Close() })
	lg, _ := logger.NewFmtLogger()
	authAgent = auth.NewAuthenticationAgent("t", []byte("0123456789abcdef0123456789abcdef"), sd, false, lg, nil)
	requireAuth = true
	sub, err := fs.Sub(webres, "web")
	if err != nil {
		t.Fatal(err)
	}
	return FSHandler(http.FileServer(http.FS(sub)))
}

func pwaGet(h http.Handler, method, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
	return w
}

func TestPWAFilesArePublicWithExactHeaders(t *testing.T) {
	h := pwaHandler(t)
	want := map[string][2]string{
		"/manifest.webmanifest": {"application/manifest+json; charset=utf-8", "no-cache"},
		"/sw.js":                {"text/javascript; charset=utf-8", "no-cache, max-age=0"},
		"/offline.html":         {"text/html; charset=utf-8", "no-cache"},
	}
	for p, w := range want {
		r := pwaGet(h, http.MethodGet, p)
		if r.Code != 200 {
			t.Errorf("%s without a session: %d, want 200", p, r.Code)
		}
		if ct := r.Header().Get("Content-Type"); ct != w[0] {
			t.Errorf("%s content type %q, want %q", p, ct, w[0])
		}
		if cc := r.Header().Get("Cache-Control"); cc != w[1] {
			t.Errorf("%s cache control %q, want %q", p, cc, w[1])
		}
		if r.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: no nosniff", p)
		}
		if r.Body.Len() == 0 {
			t.Errorf("%s: empty body", p)
		}
		head := pwaGet(h, http.MethodHead, p)
		if head.Code != 200 || head.Body.Len() != 0 {
			t.Errorf("HEAD %s: %d with %d bytes", p, head.Code, head.Body.Len())
		}
		for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			if c := pwaGet(h, m, p).Code; c != http.StatusMethodNotAllowed {
				t.Errorf("%s %s: %d, want 405", m, p, c)
			}
		}
	}
	if pwaGet(h, http.MethodGet, "/sw.js").Header().Get("Service-Worker-Allowed") != "/" {
		t.Error("sw.js: Service-Worker-Allowed header missing")
	}
	// the list is exact: pages and the API still need a session
	for _, p := range []string{"/index.html", "/main.css", "/ui/zxui.css", "/components/phonehome.html", "/sw.js/", "/offline.html/x", "/manifest.webmanifest.bak"} {
		if c := pwaGet(h, http.MethodGet, p).Code; c != http.StatusTemporaryRedirect {
			t.Errorf("%s without a session: %d, want 307 to the login page", p, c)
		}
	}
}

func TestPWAServiceWorkerBuildToken(t *testing.T) {
	h := pwaHandler(t)
	body := pwaGet(h, http.MethodGet, "/sw.js").Body.String()
	if strings.Contains(body, pwaBuildToken+`"`) && !strings.Contains(body, "const BUILD = \""+PRODUCT_VERSION) {
		t.Error("sw.js still holds the build token")
	}
	m := regexp.MustCompile(`const BUILD = "([^"]+)"`).FindStringSubmatch(body)
	if m == nil || !strings.HasPrefix(m[1], PRODUCT_VERSION+"-") || len(m[1]) != len(PRODUCT_VERSION)+1+12 {
		t.Fatalf("build id %v, want <version>-<12 hex>", m)
	}
	host, _ := os.Hostname()
	for _, secret := range []string{nodeUUID, host} {
		if secret != "" && strings.Contains(body, secret) {
			t.Errorf("sw.js leaks %q", secret)
		}
	}
	// a different tree gives a different build id, the same tree the same one
	a := fstest.MapFS{"web/a.js": {Data: []byte("1")}, "web/b.css": {Data: []byte("2")}}
	b := fstest.MapFS{"web/a.js": {Data: []byte("1")}, "web/b.css": {Data: []byte("3")}}
	if hashTree(a, "web") == hashTree(b, "web") {
		t.Error("the build hash did not change with the content")
	}
	if hashTree(a, "web") != hashTree(a, "web") || len(hashTree(a, "web")) != 12 {
		t.Error("the build hash must be stable and 12 characters")
	}
}

// The worker source has to keep the rules that keep sessions and the API out of the cache.
func TestPWAServiceWorkerRules(t *testing.T) {
	src := brandRead(t, "web", "sw.js")
	for _, must := range []string{
		`"/api/"`, `"/plugin/"`, `"/plugin.ui/"`, `"/web.ssh/"`, `"/api/v1/"`, // never handled
		`req.method !== "GET"`, `has("range")`, `has("authorization")`, // method and headers pass through
		`response.redirected`, `text/html`, `no-store`, `response.type !== "basic"`, // never store a redirect, a page or no-store
		`req.mode === "navigate"`, `OFFLINE`,
	} {
		if !strings.Contains(src, must) {
			t.Errorf("sw.js lost its rule %s", must)
		}
	}
	if strings.Contains(src, "skipWaiting()") && !strings.Contains(src, `"SKIP_WAITING"`) {
		t.Error("sw.js must only skip waiting when the person asked")
	}
	// the install handler must not call skipWaiting by itself
	install := src[strings.Index(src, `addEventListener("install"`):strings.Index(src, `addEventListener("activate"`)]
	if strings.Contains(install, "skipWaiting") {
		t.Error("install must not skip waiting")
	}
	// a navigation is network only: no cache.put in the navigate branch
	nav := src[strings.Index(src, `req.mode === "navigate"`):strings.Index(src, `if (!isCacheable(url))`)]
	if strings.Contains(nav, ".put(") {
		t.Error("a page navigation must never be stored")
	}
	// program files are fetched network first (a new index.html must never meet old scripts), and a log out keeps the offline page
	for _, must := range []string{`CACHE_FIRST_PREFIX`, `cache: "no-cache"`, `NETWORK_WAIT_MS`} {
		if !strings.Contains(src, must) {
			t.Errorf("sw.js lost the network-first rule %s", must)
		}
	}
	if strings.Contains(src, "stale while revalidate") && !strings.Contains(src, "if (cacheFirst) { return hit; }") {
		t.Error("only cache-first paths may answer from the cache before the network")
	}
	clear := src[strings.Index(src, `"CLEAR_RUNTIME"`):strings.Index(src, `"VERSION"`)]
	if !strings.Contains(clear, "PRECACHE") || strings.Contains(clear, "names.filter(function (n) { return n.indexOf(CACHE_PREFIX) === 0; }).map(function (n) { return caches.delete(n); })") {
		t.Error("CLEAR_RUNTIME must keep the precached files (the offline page) of the current cache")
	}
	if strings.Contains(src, `"/api`) && strings.Contains(strings.Split(src, "const STATIC_PREFIX")[1][:80], "/api") {
		t.Error("/api in the static prefix list")
	}
}

func TestPWAManifest(t *testing.T) {
	var m struct {
		ID         string                                       `json:"id"`
		Display    string                                       `json:"display"`
		StartURL   string                                       `json:"start_url"`
		Scope      string                                       `json:"scope"`
		Lang       string                                       `json:"lang"`
		ThemeColor string                                       `json:"theme_color"`
		Icons      []struct{ Src, Sizes, Type, Purpose string } `json:"icons"`
		Shortcuts  []struct{ Name, URL string }                 `json:"shortcuts"`
	}
	if err := json.Unmarshal([]byte(brandRead(t, "web", "manifest.webmanifest")), &m); err != nil {
		t.Fatal(err)
	}
	if m.ID == "" || m.Display != "standalone" || m.Lang == "" || m.Scope != "/" || !strings.HasPrefix(m.StartURL, "/") {
		t.Errorf("manifest basics: %+v", m)
	}
	if strings.Contains(m.StartURL, "login") || strings.Contains(m.StartURL, "offline") {
		t.Errorf("start_url must be the app, not a public page: %s", m.StartURL)
	}
	maskable := map[string]bool{}
	for _, i := range m.Icons {
		if strings.Contains(i.Purpose, " ") {
			t.Errorf("icon %s: one purpose per entry, got %q", i.Src, i.Purpose)
		}
		p := filepath.Join("web", filepath.FromSlash(strings.TrimPrefix(i.Src, "/")))
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Errorf("icon %s is not in the embedded folder", i.Src)
			continue
		}
		if i.Type != "image/png" {
			continue
		}
		img, err := png.Decode(bytes.NewReader(raw))
		if err != nil {
			t.Errorf("%s is not a PNG: %v", i.Src, err)
			continue
		}
		sz := img.Bounds().Dx()
		if want := i.Sizes; want != strconv.Itoa(sz)+"x"+strconv.Itoa(sz) {
			t.Errorf("%s is %dx%d, the manifest says %s", i.Src, sz, sz, want)
		}
		if i.Purpose == "maskable" {
			maskable[i.Sizes] = true
			for _, pt := range [][2]int{{0, 0}, {sz - 1, 0}, {0, sz - 1}, {sz - 1, sz - 1}, {sz / 2, 2}} {
				if _, _, _, a := img.At(pt[0], pt[1]).RGBA(); a != 0xffff {
					t.Errorf("%s must be fully opaque (point %v)", i.Src, pt)
				}
			}
		}
	}
	if !maskable["192x192"] || !maskable["512x512"] {
		t.Error("a maskable icon at 192 and 512 is required")
	}
	if len(m.Shortcuts) < 3 {
		t.Error("the shortcuts are missing")
	}
}

func TestPWAOfflinePageText(t *testing.T) {
	s := brandRead(t, "web", "offline.html")
	for _, want := range []string{"Can't reach Dunree.", "Check your VPN.", "Try again", "Dunree does not keep your sites or settings on this phone.", "prefers-color-scheme: dark", "safe-area-inset-bottom"} {
		if !strings.Contains(s, want) {
			t.Errorf("offline.html lacks %q", want)
		}
	}
	for _, bad := range []string{"{{", "http://", "https://", "src=\"/", "href=\"/"} {
		if strings.Contains(s, bad) {
			t.Errorf("offline.html must be self-contained, found %q", bad)
		}
	}
}

// Every page of the interface has the phone head: pinch zoom allowed, safe areas, manifest, both theme colours.
func TestPagesHavePhoneHead(t *testing.T) {
	for _, page := range []string{"index.html", "login.html", "reset.html"} {
		s := brandRead(t, "web", page)
		for _, want := range []string{"viewport-fit=cover", `<link rel="manifest" href="/manifest.webmanifest">`, `prefers-color-scheme: dark`, `name="mobile-web-app-capable"`, `apple-mobile-web-app-title`} {
			if !strings.Contains(s, want) {
				t.Errorf("%s: missing %s", page, want)
			}
		}
		if strings.Contains(s, "user-scalable=no") || strings.Contains(s, "maximum-scale") {
			t.Errorf("%s blocks pinch zoom", page)
		}
	}
}
