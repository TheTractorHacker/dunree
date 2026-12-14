package dnscleanup

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func cfProvider(t *testing.T, f *fakeCF, token string) Provider {
	t.Helper()
	p, err := NewCloudflare(CloudflareCreds{Token: token, BaseURL: f.base()}, Options{Sleep: func(context.Context, time.Duration) {}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCloudflareZonesAndPagedRecords(t *testing.T) {
	f := newFakeCF(t)
	for i := 1; i <= 250; i++ {
		f.add(zid1, rec(i, "A", "h"+strings.Repeat("x", i%3)+".example.com", "10.0.0.1"))
	}
	p := cfProvider(t, f, "tok")
	zs, err := p.ListZones(context.Background())
	if err != nil || len(zs) != 2 || zs[0].Name != "example.com" {
		t.Fatalf("zones %v %v", zs, err)
	}
	rs, err := p.ListRecords(context.Background(), zid1)
	if err != nil || len(rs) != 250 {
		t.Fatalf("records %d %v", len(rs), err)
	}
	if f.count("GET /client/v4/zones/"+zid1+"/dns_records") != 3 {
		t.Fatalf("expected 3 pages, calls %v", f.calls)
	}
}

func TestCloudflareBearerHeaderAndLegacyKey(t *testing.T) {
	f := newFakeCF(t)
	p := cfProvider(t, f, "secret-token")
	if _, err := p.ListZones(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.headers[0].Get("Authorization"); got != "Bearer secret-token" {
		t.Fatalf("auth header %q", got)
	}
	g, err := NewCloudflare(CloudflareCreds{Email: "a@b.c", Key: "k", BaseURL: f.base()}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.ListZones(context.Background()); err != nil {
		t.Fatal(err)
	}
	last := f.headers[len(f.headers)-1]
	if last.Get("X-Auth-Email") != "a@b.c" || last.Get("X-Auth-Key") != "k" || last.Get("Authorization") != "" {
		t.Fatalf("legacy headers %v", last)
	}
}

func TestCloudflareErrorsDoNotLeakTheToken(t *testing.T) {
	f := newFakeCF(t)
	f.token = "right"
	p := cfProvider(t, f, "wrong-secret-value")
	_, err := p.ListZones(context.Background())
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 403 {
		t.Fatalf("want APIError 403, got %v", err)
	}
	if strings.Contains(err.Error(), "wrong-secret-value") || !strings.Contains(err.Error(), "Zone:DNS:Edit") {
		t.Fatalf("message %q", err.Error())
	}
	// an unreachable provider
	u, _ := NewCloudflare(CloudflareCreds{Token: "wrong-secret-value", BaseURL: "http://127.0.0.1:1"}, Options{})
	if _, err := u.ListZones(context.Background()); err == nil || strings.Contains(err.Error(), "wrong-secret-value") {
		t.Fatalf("unreachable: %v", err)
	}
}

func TestCloudflareRateLimitRetriesThenGivesUp(t *testing.T) {
	f := newFakeCF(t)
	f.limit429 = 2
	p := cfProvider(t, f, "t")
	if _, err := p.ListZones(context.Background()); err != nil {
		t.Fatalf("two 429 then ok must work: %v", err)
	}
	f.limit429 = 100
	if _, err := p.ListZones(context.Background()); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("want ErrRateLimited, got %v", err)
	}
}

func TestCloudflareDeleteCreateAndNotFound(t *testing.T) {
	f := newFakeCF(t)
	f.add(zid1, rec(1, "A", "a.example.com", "1.2.3.4"))
	p := cfProvider(t, f, "t")
	if err := p.DeleteRecord(context.Background(), zid1, rid(1)); err != nil {
		t.Fatal(err)
	}
	if err := p.DeleteRecord(context.Background(), zid1, rid(1)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	px := true
	pr := 10
	nr, err := p.CreateRecord(context.Background(), zid1, Record{Type: "MX", Name: "example.com", Content: "mail.example.com", TTL: 300, Proxied: &px, Priority: &pr, Comment: "c", Tags: []string{"a:b"}})
	if err != nil || nr.ID == "" || nr.Priority == nil || *nr.Priority != 10 || nr.Comment != "c" {
		t.Fatalf("create %v %v", nr, err)
	}
	sent := f.records[zid1][len(f.records[zid1])-1]
	if sent["proxied"] != true || sent["comment"] != "c" || sent["ttl"].(float64) != 300 {
		t.Fatalf("body %v", sent)
	}
}

func TestCloudflareRefusesBadIDsAndURLs(t *testing.T) {
	f := newFakeCF(t)
	p := cfProvider(t, f, "t")
	for _, bad := range []string{"../zones", "x", zid1 + "/dns_records", "", strings.Repeat("g", 32)} {
		if err := p.DeleteRecord(context.Background(), zid1, bad); err == nil {
			t.Errorf("record id %q accepted", bad)
		}
		if _, err := p.ListRecords(context.Background(), bad); err == nil {
			t.Errorf("zone id %q accepted", bad)
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("bad ids reached the provider: %v", f.calls)
	}
	for _, u := range []string{"http://api.example.net/v4", "ftp://x", "https://user:pw@x/v4", "https://x/v4?a=b", "//x"} {
		if _, err := NewCloudflare(CloudflareCreds{Token: "t", BaseURL: u}, Options{}); err == nil {
			t.Errorf("base %q accepted", u)
		}
	}
	if _, err := NewCloudflare(CloudflareCreds{Token: "t\r\nX: y"}, Options{}); err == nil {
		t.Error("header injection in the token accepted")
	}
	if _, err := NewCloudflare(CloudflareCreds{}, Options{}); err == nil {
		t.Error("no credentials accepted")
	}
}

func TestCloudflareDoesNotFollowRedirects(t *testing.T) {
	var leaked bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked = true
		}
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) }))
	defer redir.Close()
	p, _ := NewCloudflare(CloudflareCreds{Token: "secret", BaseURL: redir.URL}, Options{})
	if _, err := p.ListZones(context.Background()); err == nil {
		t.Fatal("a redirect answer must be an error")
	}
	if leaked {
		t.Fatal("the token followed a redirect")
	}
}

func TestProviderFromACMECredentials(t *testing.T) {
	f := newFakeCF(t)
	p, err := ProviderFromACME("Cloudflare", `{"AuthToken":"abc","BaseURL":"`+f.base()+`","PropagationTimeout":"60"}`, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.ListZones(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := ProviderFromACME("route53", `{}`, Options{}); err == nil {
		t.Fatal("an unsupported provider must be refused")
	}
	if _, err := ProviderFromACME("cloudflare", `{`, Options{}); err == nil {
		t.Fatal("broken credentials must be refused")
	}
	if _, err := ProviderFromACME("cloudflare", `{"ZoneToken":"z","BaseURL":"`+f.base()+`"}`, Options{}); err != nil {
		t.Fatalf("zone token alone: %v", err)
	}
}
