package dynamicproxy

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy/loadbalance"
	"github.com/gorilla/websocket"
)

// seenBackend records the last request it got and answers with its name
func seenBackend(t *testing.T, name string) (string, *http.Request) {
	t.Helper()
	seen := &http.Request{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*seen = *r.Clone(r.Context())
		if r.URL.Path == "/redirect" {
			w.Header().Set("Location", "http://"+r.Host+"/elsewhere")
			w.Header().Set("Zr-Origin-Location", "http://10.0.0.1/secret")
			w.WriteHeader(http.StatusFound)
			return
		}
		io.WriteString(w, name)
	}))
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "http://"), seen
}

func addIsoRule(t *testing.T, router *Router, name, upstream string, mod func(*ProxyEndpoint)) *ProxyEndpoint {
	t.Helper()
	ep := GetDefaultProxyEndpoint()
	ep.ProxyType = ProxyTypeHost
	ep.RootOrMatchingDomain = name
	ep.ActiveOrigins = []*loadbalance.Upstream{{OriginIpOrDomain: upstream, Weight: 1}}
	if mod != nil {
		mod(&ep)
	}
	if _, err := router.PrepareProxyRoute(&ep); err != nil {
		t.Fatal(err)
	}
	router.ProxyEndpoints.Store(name, &ep)
	return &ep
}

func withBasicAuth(ep *ProxyEndpoint) {
	ep.AuthenticationProvider = &AuthenticationProvider{AuthMethod: AuthMethodBasic}
}

func isolationRouter(t *testing.T) *Router {
	t.Helper()
	router, _ := newOpsTestRouter(t, "127.0.0.1:1")
	router.Option.Port = 443
	return router
}

func ask(router *Router, host, target string, hdr map[string]string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, target, nil)
	r.Host = host
	r.RemoteAddr = "198.51.100.1:1000"
	r.RequestURI = target
	for k, v := range hdr {
		r.Header[k] = []string{v}
	}
	router.mux.ServeHTTP(w, r)
	return w
}

func TestUpstreamNamedLikeARuleKeepsThatRulesLogin(t *testing.T) {
	router := isolationRouter(t)
	protected, _ := seenBackend(t, "secret")
	addIsoRule(t, router, "locked.invalid", protected, withBasicAuth)
	addIsoRule(t, router, "public.invalid", "locked.invalid:443", nil)

	w := ask(router, "public.invalid", "/", nil)
	if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "secret") {
		t.Fatalf("the shortcut skipped the login: %d %s", w.Code, w.Body.String())
	}

	addIsoRule(t, router, "locked.invalid", protected, func(ep *ProxyEndpoint) {
		ep.AuthenticationProvider = &AuthenticationProvider{AuthMethod: AuthMethodZorxAuth}
	})
	if w := ask(router, "public.invalid", "/", nil); w.Code == http.StatusOK || strings.Contains(w.Body.String(), "secret") {
		t.Fatalf("a rule with a sign-in must not be reachable through another name: %d", w.Code)
	}
}

func TestOnlyExactRuleNamesAndOwnPortsTakeTheShortcut(t *testing.T) {
	router := isolationRouter(t)
	wanted, _ := seenBackend(t, "wanted")
	other, _ := seenBackend(t, "other")
	addIsoRule(t, router, "*", other, nil)
	_, port, _ := net.SplitHostPort(wanted)
	addIsoRule(t, router, "named.invalid", "localhost:"+port, nil)
	if w := ask(router, "named.invalid", "/", nil); w.Body.String() != "wanted" {
		t.Errorf("a wildcard rule captured the upstream: %d %s", w.Code, w.Body.String())
	}
	//a rule of that exact name, but the upstream port is not one of the proxy's
	addIsoRule(t, router, "localhost", other, nil)
	if w := ask(router, "named.invalid", "/", nil); w.Body.String() != "wanted" {
		t.Errorf("the upstream port was ignored: %d %s", w.Code, w.Body.String())
	}
}

func TestAddressesThatMayBeThisProxy(t *testing.T) {
	local := []net.IP{net.ParseIP("192.168.1.5")}
	for ip, want := range map[string]bool{"127.0.0.1": true, "192.168.1.5": true, "192.168.1.9": false, "10.1.1.1": false, "203.0.113.7": true} {
		if got := addressesMayBeThisProxy([]net.IP{net.ParseIP(ip)}, local); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
}

func TestRulesWithLoginDropForgedIdentityHeaders(t *testing.T) {
	router := isolationRouter(t)
	backend, seen := seenBackend(t, "ok")
	addIsoRule(t, router, "locked.invalid", backend, func(ep *ProxyEndpoint) {
		withBasicAuth(ep)
		ep.AuthenticationProvider.BasicAuthExceptionRules = []*BasicAuthExceptionRule{{PathPrefix: "/open"}}
	})
	forged := map[string]string{"Remote_user": "admin", "X-Forwarded-User": "admin", "X-Auth-Request-User": "admin",
		"X-Webauth-User": "admin", "X_remote_user": "admin", "X-Other": "kept"}
	if w := ask(router, "locked.invalid", "/open", forged); w.Code != http.StatusOK {
		t.Fatalf("%d", w.Code)
	}
	for name := range forged {
		got := seen.Header.Get(name)
		if name == "X-Other" {
			if got != "kept" {
				t.Error("an ordinary header was removed")
			}
		} else if got != "" {
			t.Errorf("%s reached the backend", name)
		}
	}
}

func TestParentSegmentsDoNotLeaveABasePath(t *testing.T) {
	router := isolationRouter(t)
	backend, seen := seenBackend(t, "ok")
	addIsoRule(t, router, "base.invalid", backend+"/public", nil)
	addIsoRule(t, router, "dir.invalid", backend, func(ep *ProxyEndpoint) {
		ep.VirtualDirectories = []*VirtualDirectoryEndpoint{{MatchingPath: "/app", Domain: backend + "/appbase"}}
	})
	for host, targets := range map[string][]string{
		"base.invalid": {"/../private", "/%2e%2e/private", "/a/..%2f..%2fprivate", "/a/..;x/private"},
		"dir.invalid":  {"/app/../private", "/app/%2E%2E/private"},
	} {
		for _, target := range targets {
			*seen = http.Request{}
			if w := ask(router, host, target, nil); w.Code != http.StatusBadRequest || seen.URL != nil {
				t.Errorf("%s%s: %d, reached the backend: %v", host, target, w.Code, seen.URL)
			}
		}
	}
	if w := ask(router, "base.invalid", "/a..b/...", nil); w.Code != http.StatusOK {
		t.Errorf("names that only contain dots are fine: %d", w.Code)
	}
	ask(router, "dir.invalid", "/apple", nil)
	if seen.URL == nil || seen.URL.Path != "/apple" {
		t.Errorf("/apple is not inside /app: %v", seen.URL)
	}
}

func TestBackendAddressIsNotSentToVisitors(t *testing.T) {
	router := isolationRouter(t)
	backend, _ := seenBackend(t, "ok")
	addIsoRule(t, router, "r.invalid", backend, nil)
	w := ask(router, "r.invalid", "/redirect", nil)
	if got := w.Header().Get("Zr-Origin-Location"); got != "" {
		t.Errorf("Zr-Origin-Location: %q", got)
	}
}

func TestVdirWebSocketChecksTheOriginUnlessAllowed(t *testing.T) {
	for _, allow := range []bool{false, true} {
		router := isolationRouter(t)
		ws := wsEchoBackend(t)
		sep := addIsoRule(t, router, "ws.invalid", "127.0.0.1:1", func(ep *ProxyEndpoint) {
			ep.VirtualDirectories = []*VirtualDirectoryEndpoint{{MatchingPath: "/app", Domain: ws, SkipWebSocketOriginCheck: allow}}
		})
		front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			router.mux.(*ProxyHandler).vdirRequest(w, r, sep.VirtualDirectories[0])
		}))
		defer front.Close()
		status := wsDialStatus(t, front.URL+"/app/", "https://evil.invalid")
		want := http.StatusForbidden
		if allow {
			want = http.StatusSwitchingProtocols
		}
		if status != want {
			t.Errorf("allow=%v: foreign origin answered %d, want %d", allow, status, want)
		}
	}
}

func wsEchoBackend(t *testing.T) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
		if c, err := up.Upgrade(w, r, nil); err == nil {
			c.Close()
		}
	}))
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "http://")
}

func wsDialStatus(t *testing.T, url, origin string) int {
	t.Helper()
	c, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(url, "http"), http.Header{"Origin": {origin}})
	if err == nil {
		c.Close()
	}
	if resp == nil {
		t.Fatal(err)
	}
	return resp.StatusCode
}
