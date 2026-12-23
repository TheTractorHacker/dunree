package dynamicproxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy/loadbalance"
)

type fakeStaticSite struct {
	held   string
	wanted bool
}

func (f fakeStaticSite) ListeningOn() string { return f.held }
func (f fakeStaticSite) Wanted() bool        { return f.wanted }
func (f fakeStaticSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte("own files"))
}

// The default site never dials a port of this machine that the built-in web server does not hold
func TestDefaultSiteNeverDialsAForeignPort(t *testing.T) {
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("another program")) }))
	defer foreign.Close()
	for _, wanted := range []bool{true, false} {
		router, _, _ := newNonTLSTestRouter(t)
		router.Root = &ProxyEndpoint{ProxyType: ProxyTypeRoot, RootOrMatchingDomain: "/", parent: router}
		router.Root.DefaultSiteOption = DefaultSite_InternalStaticWebServer
		router.Root.ActiveOrigins = []*loadbalance.Upstream{{OriginIpOrDomain: strings.TrimPrefix(foreign.URL, "http://")}}
		router.Option.StaticSite = fakeStaticSite{wanted: wanted}
		w := httptest.NewRecorder()
		router.mux.(*ProxyHandler).handleRootRouting(w, httptest.NewRequest("GET", "http://unknown.example.org/", nil))
		if strings.Contains(w.Body.String(), "another program") || (wanted && w.Body.String() != "own files") || (!wanted && w.Code != http.StatusNotFound) {
			t.Errorf("wanted=%v: %d %q", wanted, w.Code, w.Body.String())
		}
	}
}

// With the HTTPS redirect off, a configured name and an unknown one get the same answer on port 80
func TestPort80DoesNotTellWhichNamesExist(t *testing.T) {
	router, sep, _ := newNonTLSTestRouter(t)
	router.Option.ForceHttpsRedirect = false
	router.Option.Port = 443
	router.ProxyEndpoints.Store(sep.RootOrMatchingDomain, sep)
	router.Root = &ProxyEndpoint{ProxyType: ProxyTypeRoot, RootOrMatchingDomain: "/", parent: router, DefaultSiteOption: DefaultSite_NotFoundPage, AuthenticationProvider: &AuthenticationProvider{}}
	ask := func(host string) (int, string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "http://"+host+"/x", nil)
		r.RemoteAddr = "198.51.100.1:1000"
		router.handlePort80Request(w, r)
		return w.Code, w.Body.String()
	}
	c1, b1 := ask(sep.RootOrMatchingDomain)
	c2, b2 := ask("unknown.example.org")
	if c1 != c2 || b1 != b2 {
		t.Fatalf("configured: %d %q, unknown: %d %q", c1, b1, c2, b2)
	}
}
