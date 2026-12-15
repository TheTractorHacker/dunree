package auth

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func req(remote string, hdr map[string]string, withTLS bool) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = remote
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	if withTLS {
		r.TLS = &tls.ConnectionState{}
	}
	return r
}

func TestRequestIsHTTPS(t *testing.T) {
	defer SetTrustedProxyCheck(nil)
	// no check registered: headers are never believed
	if RequestIsHTTPS(req("10.1.0.5:4000", map[string]string{"X-Forwarded-Proto": "https"}, false)) {
		t.Fatal("a forwarded header was believed without a trusted proxy list")
	}
	SetTrustedProxyCheck(func(ip string) bool { return ip == "10.1.0.5" })
	cases := []struct {
		name   string
		remote string
		hdr    map[string]string
		tls    bool
		want   bool
	}{
		{"real TLS", "198.51.100.7:1", nil, true, true},
		{"plain, no header", "198.51.100.7:1", nil, false, false},
		{"untrusted peer spoofs https", "198.51.100.7:1", map[string]string{"X-Forwarded-Proto": "https"}, false, false},
		{"untrusted peer spoofs Forwarded", "198.51.100.7:1", map[string]string{"Forwarded": "proto=https"}, false, false},
		{"trusted proxy says https", "10.1.0.5:55", map[string]string{"X-Forwarded-Proto": "https"}, false, true},
		{"trusted proxy says HTTPS (case)", "10.1.0.5:55", map[string]string{"X-Forwarded-Proto": "HTTPS"}, false, true},
		{"trusted proxy says http", "10.1.0.5:55", map[string]string{"X-Forwarded-Proto": "http"}, false, false},
		{"first value of a chain wins", "10.1.0.5:55", map[string]string{"X-Forwarded-Proto": "http, https"}, false, false},
		{"Forwarded header", "10.1.0.5:55", map[string]string{"Forwarded": `for=1.2.3.4;proto=https;by=10.1.0.5`}, false, true},
		{"Forwarded quoted http", "10.1.0.5:55", map[string]string{"Forwarded": `proto="http"`}, false, false},
		{"trusted proxy, no header", "10.1.0.5:55", nil, false, false},
		{"garbage remote", "nonsense", map[string]string{"X-Forwarded-Proto": "https"}, false, false},
	}
	for _, c := range cases {
		if got := RequestIsHTTPS(req(c.remote, c.hdr, c.tls)); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestSessionOptionsSecureFollowsTrustedProxy(t *testing.T) {
	defer SetTrustedProxyCheck(nil)
	SetTrustedProxyCheck(func(ip string) bool { return ip == "10.1.0.5" })
	if !newSessionOptions(req("10.1.0.5:1", map[string]string{"X-Forwarded-Proto": "https"}, false), 60).Secure {
		t.Fatal("cookie behind a trusted TLS proxy must be Secure")
	}
	if newSessionOptions(req("203.0.113.9:1", map[string]string{"X-Forwarded-Proto": "https"}, false), 60).Secure {
		t.Fatal("spoofed header from an untrusted peer must not change the cookie")
	}
}
