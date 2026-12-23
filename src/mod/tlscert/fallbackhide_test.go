package tlscert

import (
	"crypto/tls"
	"path/filepath"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/info/logger"
)

func TestFallbackCertificateHidesItsNamesFromOtherRules(t *testing.T) {
	lg, _ := logger.NewFmtLogger()
	dir := t.TempDir()
	m, err := NewManagerWithTmp(filepath.Join(dir, "certs"), filepath.Join(dir, "tmp"), lg)
	if err != nil {
		t.Fatal(err)
	}
	m.SetHostSpecificTlsBehavior(defaultHostSpecificTlsBehavior)
	if err := m.GenerateSelfSignedCertificate("vpn.example.test", []string{"vpn.example.test", "nas.example.test"}, "default.pem", "default.key"); err != nil {
		t.Fatal(err)
	}
	m.UpdateLoadedCertList()
	m.FallbackCert = "default"
	m.IsKnownHost = func(n string) bool { return n == "rule.example.org" }
	names := func(sni string) []string {
		c, err := m.GetCert(&tls.ClientHelloInfo{ServerName: sni})
		if err != nil || c == nil {
			return nil
		}
		leaf := c.Leaf
		if leaf == nil {
			t.Fatal("no leaf")
		}
		return leaf.DNSNames
	}
	if got := names("rule.example.org"); len(got) != 2 {
		t.Fatalf("option off keeps today's answer: %v", got)
	}
	m.RejectUnknownSNI.Store(true)
	if got := names("rule.example.org"); len(got) != 1 || got[0] != "localhost" {
		t.Fatalf("a rule without a certificate was shown %v", got)
	}
	if got := names("nas.example.test"); len(got) != 2 {
		t.Fatalf("a covered name: %v", got)
	}
	if got := m.DefaultCertNames(); len(got) != 2 {
		t.Fatalf("default cert names %v", got)
	}
}
