package webuitls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func ensure(t *testing.T, dir string, extra ...net.IP) *CertInfo {
	t.Helper()
	info, err := EnsureCertOpts(dir, ModeAuto, Options{ExtraIPs: extra})
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestCAProperties(t *testing.T) {
	dir := newWebuiDir(t)
	info := ensure(t, dir)
	ca := info.CA
	if ca == nil || !info.CACreated {
		t.Fatal("expected a new CA")
	}
	c := ca.Cert
	if c.Subject.CommonName != "Dunree local CA" || !c.IsCA || !c.MaxPathLenZero || c.MaxPathLen != 0 {
		t.Errorf("CA basics wrong: %+v", c.Subject)
	}
	if c.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
		t.Errorf("CA key usage %v", c.KeyUsage)
	}
	if len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Errorf("CA must be limited to serverAuth")
	}
	if c.NotAfter.Sub(c.NotBefore) < 9*365*24*time.Hour {
		t.Errorf("CA is not long lived")
	}
	if len(c.SubjectKeyId) == 0 {
		t.Errorf("CA has no subject key id (Android and iOS want one)")
	}
	// the key never leaves: 0600, folder 0700, and the public file holds no key
	caDir := CADirFor(dir)
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(filepath.Join(caDir, CAKeyName)); st.Mode().Perm() != 0600 {
			t.Errorf("ca.key mode %v", st.Mode().Perm())
		}
		if st, _ := os.Stat(caDir); st.Mode().Perm() != 0700 {
			t.Errorf("CA folder mode %v", st.Mode().Perm())
		}
	}
	pub := ReadCACertPEM(dir)
	if pub == nil || strings.Contains(string(pub), "PRIVATE KEY") {
		t.Error("public CA file must hold only the certificate")
	}
	// the leaf
	leaf := info.Certificate.Leaf
	if leaf.IsCA || len(leaf.AuthorityKeyId) == 0 || len(leaf.ExtKeyUsage) != 1 {
		t.Errorf("leaf shape wrong")
	}
	if err := ca.VerifyLeaf(leaf, "127.0.0.1"); err != nil {
		t.Errorf("leaf does not chain to the CA: %v", err)
	}
	if leaf.NotAfter.Sub(leaf.NotBefore) > 825*24*time.Hour {
		t.Errorf("leaf lives longer than the iOS limit of 825 days")
	}
}

func TestCANameConstraints(t *testing.T) {
	dir := newWebuiDir(t)
	info := ensure(t, dir)
	ca := info.CA
	for _, ok := range []string{"10.1.0.9", "10.1.0.25", "172.20.3.4", "192.168.1.1", "127.0.0.1", "::1"} {
		if !ca.PermitsIP(net.ParseIP(ok)) {
			t.Errorf("%s should be permitted", ok)
		}
	}
	for _, bad := range []string{"8.8.8.8", "172.32.0.1", "11.0.0.1", "2001:db8::1"} {
		if ca.PermitsIP(net.ParseIP(bad)) {
			t.Errorf("%s must not be permitted", bad)
		}
	}
	if ca.PermitsDNS("example.com") || !ca.PermitsDNS("localhost") {
		t.Error("DNS constraint wrong")
	}
	// a certificate for a public address or name, signed by this very CA, must be rejected by a verifier
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, tc := range []struct {
		name string
		ips  []net.IP
		dns  []string
		host string
	}{
		{"public ip", []net.IP{net.ParseIP("8.8.8.8")}, nil, "8.8.8.8"},
		{"public name", nil, []string{"bank.example.com"}, "bank.example.com"},
	} {
		serial, _ := randSerial()
		tpl := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: tc.ips, DNSNames: tc.dns}
		der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, &priv.PublicKey, ca.Key)
		if err != nil {
			t.Fatal(err)
		}
		l, _ := x509.ParseCertificate(der)
		if err := ca.VerifyLeaf(l, tc.host); err == nil {
			t.Errorf("%s: the constraints did not stop it", tc.name)
		}
	}
}

func TestExtraIPFloating(t *testing.T) {
	dir := newWebuiDir(t)
	fl := net.ParseIP("10.1.0.9")
	info := ensure(t, dir, fl, net.ParseIP("8.8.4.4"))
	if err := info.CA.VerifyLeaf(info.Certificate.Leaf, "10.1.0.9"); err != nil {
		t.Errorf("floating IP not covered: %v", err)
	}
	if info.Certificate.Leaf.VerifyHostname("8.8.4.4") == nil {
		t.Error("an address outside the CA must be left out")
	}
	// the floating IP appears later: the certificate is renewed, the CA stays
	dir2 := newWebuiDir(t)
	a := ensure(t, dir2)
	b := ensure(t, dir2, fl)
	if !b.Generated || b.CA.Fingerprint() != a.CA.Fingerprint() {
		t.Error("new address: new leaf, same CA expected")
	}
}

func TestRenewalKeepsCA(t *testing.T) {
	dir := newWebuiDir(t)
	a := ensure(t, dir)
	// age the server certificate: replace it with one that ends in 10 days, signed by the same CA
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	old := *a.CA
	der, err := (&old).signLeaf(priv, &priv.PublicKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	tmpl, _ := x509.ParseCertificate(der)
	short := &x509.Certificate{SerialNumber: tmpl.SerialNumber, Subject: tmpl.Subject, NotBefore: time.Now().Add(-780 * 24 * time.Hour), NotAfter: time.Now().Add(10 * 24 * time.Hour),
		KeyUsage: tmpl.KeyUsage, ExtKeyUsage: tmpl.ExtKeyUsage, DNSNames: tmpl.DNSNames, IPAddresses: tmpl.IPAddresses}
	der, _ = x509.CreateCertificate(rand.Reader, short, a.CA.Cert, &priv.PublicKey, a.CA.Key)
	kd, _ := x509.MarshalECPrivateKey(priv)
	os.WriteFile(filepath.Join(dir, CertFileName), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644)
	os.WriteFile(filepath.Join(dir, KeyFileName), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0600)

	b := ensure(t, dir)
	if !b.Generated || b.CACreated {
		t.Fatalf("expected a renewed server certificate (generated=%v) with the same CA (created=%v)", b.Generated, b.CACreated)
	}
	if b.CA.Fingerprint() != a.CA.Fingerprint() {
		t.Fatal("the CA changed on renewal: devices would have to trust it again")
	}
	if b.Fingerprint == "" || b.Certificate.Leaf.NotAfter.Before(time.Now().Add(700*24*time.Hour)) {
		t.Error("the new server certificate is not fresh")
	}
	if err := b.CA.VerifyLeaf(b.Certificate.Leaf, "127.0.0.1"); err != nil {
		t.Error(err)
	}
	// a start without a change keeps both
	c := ensure(t, dir)
	if c.Generated || c.Fingerprint != b.Fingerprint {
		t.Error("an unchanged start must reuse the certificate")
	}
}

func TestMigrationFromSelfSigned(t *testing.T) {
	dir := newWebuiDir(t)
	names, ips := LocalIdentities()
	// what an earlier Dunree wrote: a healthy self-signed pair with the marker
	writeTestPair(t, dir, names, ips, time.Now().Add(-time.Hour), time.Now().Add(3000*24*time.Hour), true)
	oldFP, _ := loadPair(filepath.Join(dir, CertFileName), filepath.Join(dir, KeyFileName))
	info := ensure(t, dir)
	if !info.Generated || info.CA == nil || info.Fingerprint == oldFP.Fingerprint {
		t.Fatal("the old self-signed certificate must be replaced by one from the CA")
	}
	if err := info.CA.VerifyLeaf(info.Certificate.Leaf, "127.0.0.1"); err != nil {
		t.Error(err)
	}
	// custom is untouched by all of this
	cdir := newWebuiDir(t)
	writeTestPair(t, cdir, names, ips, time.Now().Add(-time.Hour), time.Now().Add(3000*24*time.Hour), false)
	before, _ := os.ReadFile(filepath.Join(cdir, CertFileName))
	ci, err := EnsureCert(cdir, ModeCustom)
	if err != nil || ci.CA != nil || ci.Generated {
		t.Fatalf("custom must not make a CA: %v", err)
	}
	if _, err := os.Stat(CADirFor(cdir)); err == nil {
		t.Error("custom mode created a CA folder")
	}
	after, _ := os.ReadFile(filepath.Join(cdir, CertFileName))
	if string(before) != string(after) {
		t.Error("custom certificate modified")
	}
}

func TestParseCAPairRejects(t *testing.T) {
	d1, d2 := newWebuiDir(t), newWebuiDir(t)
	a, b := ensure(t, d1).CA, ensure(t, d2).CA
	ak, _ := os.ReadFile(filepath.Join(CADirFor(d1), CAKeyName))
	if _, err := ParseCAPair(b.PEM, ak); err == nil {
		t.Error("a key that does not belong to the certificate must be rejected")
	}
	if _, err := ParseCAPair(a.PEM, ak); err != nil {
		t.Error(err)
	}
	if _, err := ParseCAPair([]byte("nope"), ak); err == nil {
		t.Error("garbage accepted")
	}
	// a normal server certificate is not a CA
	leafPEM, _ := os.ReadFile(filepath.Join(d1, CertFileName))
	if _, err := ParseCAPair(leafPEM, ak); err == nil {
		t.Error("a server certificate was taken for a CA")
	}
}

func TestBrokenCAIsReplaced(t *testing.T) {
	dir := newWebuiDir(t)
	a := ensure(t, dir)
	os.WriteFile(filepath.Join(CADirFor(dir), CAKeyName), []byte("broken"), 0600)
	b := ensure(t, dir)
	if !b.CACreated || b.CA.Fingerprint() == a.CA.Fingerprint() || !b.Generated {
		t.Error("an unusable CA must be replaced together with the server certificate")
	}
}

func TestMobileConfig(t *testing.T) {
	info := ensure(t, newWebuiDir(t))
	p := string(MobileConfig(info.CA.Cert))
	for _, want := range []string{"com.apple.security.root", "<data>", "PayloadUUID", "Dunree local CA"} {
		if !strings.Contains(p, want) {
			t.Errorf("profile lacks %q", want)
		}
	}
	if strings.Contains(p, "PRIVATE KEY") {
		t.Error("key in profile")
	}
	if string(MobileConfig(info.CA.Cert)) != p {
		t.Error("the profile must be stable so a reinstall replaces it")
	}
}

// makeTestCA builds a CA with the given template tweaks, for the policy tests.
func makeTestCA(t *testing.T, tweak func(*x509.Certificate)) ([]byte, []byte) {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, n10, _ := net.ParseCIDR("10.0.0.0/8")
	tpl := &x509.Certificate{
		SerialNumber: big1(), Subject: pkixName("x"), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true, MaxPathLen: 0, MaxPathLenZero: true,
		PermittedIPRanges: []*net.IPNet{n10}, PermittedDNSDomains: []string{"localhost"}, PermittedDNSDomainsCritical: true,
	}
	tweak(tpl)
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(priv)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
}

func TestParseCAPairPolicy(t *testing.T) {
	_, n8, _ := net.ParseCIDR("8.0.0.0/8")
	_, host, _ := net.ParseCIDR("8.8.8.8/32")
	cases := []struct {
		name  string
		tweak func(*x509.Certificate)
		ok    bool
	}{
		{"narrow CA", func(c *x509.Certificate) {}, true},
		{"single public host", func(c *x509.Certificate) { c.PermittedIPRanges = append(c.PermittedIPRanges, host) }, true},
		{"no constraints", func(c *x509.Certificate) {
			c.PermittedIPRanges, c.PermittedDNSDomains, c.PermittedDNSDomainsCritical = nil, nil, false
		}, false},
		{"no path limit", func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = -1, false }, false},
		{"path length 1", func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = 1, false }, false},
		{"public range", func(c *x509.Certificate) { c.PermittedIPRanges = append(c.PermittedIPRanges, n8) }, false},
		{"public name", func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"company.com"} }, false},
		{"a TLD", func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"com"} }, false},
		{"not critical", func(c *x509.Certificate) { c.PermittedDNSDomainsCritical = false }, false},
		{"code signing", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning} }, false},
		{"any usage", func(c *x509.Certificate) { c.ExtKeyUsage = nil }, false},
		{"two usages", func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
		}, false},
	}
	for _, c := range cases {
		crt, key := makeTestCA(t, c.tweak)
		_, err := ParseCAPair(crt, key)
		if (err == nil) != c.ok {
			t.Errorf("%s: ok=%v, err=%v", c.name, c.ok, err)
		}
	}
}

func TestCreatedCAIsNarrow(t *testing.T) {
	ca := ensure(t, newWebuiDir(t)).CA
	if _, err := ParseCAPair(ca.PEM, mustRead(t, ca)); err != nil {
		t.Fatal(err)
	}
	for _, r := range ca.Cert.PermittedIPRanges {
		if !r.IP.IsPrivate() && !r.IP.IsLoopback() {
			t.Errorf("public range %s in the CA", r)
		}
	}
	for _, d := range ca.Cert.PermittedDNSDomains {
		if strings.Contains(d, ".") && !privateDNSName(d) {
			t.Errorf("public name %s in the CA", d)
		}
	}
}

func mustRead(t *testing.T, ca *CA) []byte {
	kd, _ := x509.MarshalECPrivateKey(ca.Key)
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
}

func TestCorruptCAIsMovedAside(t *testing.T) {
	dir := newWebuiDir(t)
	a := ensure(t, dir)
	caDir := CADirFor(dir)
	os.WriteFile(filepath.Join(caDir, CAKeyName), []byte("broken"), 0600)
	b := ensure(t, dir)
	if !b.CACreated || b.CA.Fingerprint() == a.CA.Fingerprint() {
		t.Fatal("expected a new CA")
	}
	m, _ := filepath.Glob(caDir + ".bad-*")
	if len(m) != 1 {
		t.Fatalf("the unusable CA must be kept as webui-ca.bad-*, got %v", m)
	}
	if _, err := os.Stat(filepath.Join(m[0], CACertName)); err != nil {
		t.Error("old certificate not kept")
	}
}

func TestMissingKeyIsNotSilentlyOverwritten(t *testing.T) {
	dir := newWebuiDir(t)
	ensure(t, dir)
	caDir := CADirFor(dir)
	os.Remove(filepath.Join(caDir, CAKeyName))
	ensure(t, dir)
	if m, _ := filepath.Glob(caDir + ".bad-*"); len(m) != 1 {
		t.Fatal("a half missing pair must be moved aside, not overwritten")
	}
}

func TestReplaceCA(t *testing.T) {
	dir := newWebuiDir(t)
	a := ensure(t, dir)
	caDir := CADirFor(dir)
	b, err := ReplaceCA(caDir)
	if err != nil || b.Fingerprint() == a.CA.Fingerprint() {
		t.Fatalf("not replaced: %v", err)
	}
	if m, _ := filepath.Glob(caDir + ".old-*"); len(m) != 1 {
		t.Error("the old public certificate should be kept")
	}
	if m, _ := filepath.Glob(caDir + ".old-*"); len(m) == 1 {
		if bs, _ := os.ReadFile(m[0]); strings.Contains(string(bs), "PRIVATE") {
			t.Error("the old key must not be kept")
		}
	}
	c := ensure(t, dir) // the server certificate follows the new CA
	if c.CA.Fingerprint() != b.Fingerprint() || c.CA.VerifyLeaf(c.Certificate.Leaf, "127.0.0.1") != nil {
		t.Error("leaf not re-signed by the new CA")
	}
}

func TestMarkedForeignPairIsBackedUp(t *testing.T) {
	dir := newWebuiDir(t)
	names, ips := LocalIdentities()
	writeTestPair(t, dir, names, ips, time.Now().Add(-time.Hour), time.Now().Add(3000*24*time.Hour), true)
	old, _ := os.ReadFile(filepath.Join(dir, CertFileName))
	ensure(t, dir)
	bak, err := os.ReadFile(filepath.Join(dir, CertFileName+".bak"))
	if err != nil || string(bak) != string(old) {
		t.Error("the replaced certificate must be kept as webui.crt.bak")
	}
	if _, err := os.Stat(filepath.Join(dir, KeyFileName+".bak")); err != nil {
		t.Error("key backup missing")
	}
}

func TestRenewSwapsCertificate(t *testing.T) {
	dir := newWebuiDir(t)
	info := ensure(t, dir)
	fp := info.Snapshot().Fingerprint
	if ch, err := info.Renew(dir, ModeAuto, Options{}); err != nil || ch {
		t.Fatalf("nothing to renew: %v %v", ch, err)
	}
	os.Remove(filepath.Join(dir, CertFileName))
	if ch, err := info.Renew(dir, ModeAuto, Options{}); err != nil || !ch {
		t.Fatalf("expected a new certificate: %v %v", ch, err)
	}
	if info.Snapshot().Fingerprint == fp || info.Current().Leaf == nil {
		t.Error("not swapped")
	}
}

func big1() *big.Int              { return big.NewInt(1) }
func pkixName(n string) pkix.Name { return pkix.Name{CommonName: n} }
