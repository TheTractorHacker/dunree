package webuitls

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

/*
	ca.go

	The local certificate authority of -webui_tls auto.

	A browser or phone refuses to install an app (service worker) from a page whose certificate it does not
	trust. A plain self-signed certificate can only be trusted one server at a time, and every renewal asks again.
	So Dunree makes a small "Dunree local CA" once, and signs the server certificate with it. A device trusts the CA
	once; every later server certificate (renewals, a second server that shares the CA, the floating IP) works.

	Safety of that CA, in layers:
	  - the CA key stays in <conf>/webui-ca/ca.key (0600, folder 0700); nothing serves it. Only ca.crt is public;
	  - the CA certificate carries name constraints: it can only vouch for the private address ranges
	    (10/8, 172.16/12, 192.168/16, 127/8, ::1, fc00::/7) and and for the
	    names "localhost" and the first part of the host name of that machine (no public address, no public name). A stolen CA certificate (or key) is no use against
	    a public site: a browser that honours constraints (Chrome, Brave, Edge, Firefox, Safari, Android, Windows) refuses it;
	  - the only extended key usage is serverAuth, so it cannot sign code or e-mail;
	  - path length 0: it signs server certificates, never another CA;
	  - it lasts 10 years, and a CA that is wider than this (see ParseCAPair) is refused when it arrives from another server.
	The server certificate is valid 800 days (iOS accepts at most 825) and is renewed 60 days before it ends.
*/

const (
	// CADirName is the folder beside the web UI folder that holds the CA.
	CADirName    = "webui-ca"
	CACertName   = "ca.crt"
	CAKeyName    = "ca.key"
	CAName       = "Dunree local CA"
	CAValidity   = 10 * 365 * 24 * time.Hour
	LeafValidity = 800 * 24 * time.Hour
	// LeafRenewBefore is how long before the end of the server certificate a new one is made.
	LeafRenewBefore = 60 * 24 * time.Hour
)

// caPrivateRanges are the address ranges every Dunree CA may vouch for.
var caPrivateRanges = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7"}

// CA is a loaded certificate authority.
type CA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
	PEM  []byte // the public certificate, PEM
}

// CADirFor returns the CA folder that belongs to a web UI folder (the folder beside it).
func CADirFor(webuiDir string) string {
	return filepath.Join(filepath.Dir(filepath.Clean(webuiDir)), CADirName)
}

// ParseCAPair parses and checks a CA certificate and key (PEM). It accepts only a CA that is as narrow as the one
// Dunree makes: a CA with path length 0, a critical name constraint that lists only private address ranges (or single
// hosts) and harmless names, and serverAuth as the only key usage. Anything wider is refused, so a CA that arrives
// through the cluster sync can never become a universal root of trust on a device.
func ParseCAPair(crtPEM, keyPEM []byte) (*CA, error) { return parseCAPair(crtPEM, keyPEM, true) }

func parseCAPair(crtPEM, keyPEM []byte, strictNames bool) (*CA, error) {
	cb, _ := pem.Decode(crtPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, errors.New("the CA certificate is not a PEM certificate")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("the certificate is not a certificate authority")
	}
	if err := checkCAConstraints(cert, strictNames); err != nil {
		return nil, err
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, errors.New("the CA key is not PEM")
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the CA key cannot be read: %w", err)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("the CA key does not belong to the CA certificate")
	}
	if time.Now().After(cert.NotAfter) {
		return nil, errors.New("the CA certificate has expired")
	}
	return &CA{Cert: cert, Key: key, PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})}, nil
}

// publicTLDs are single names that must never be a permitted name of the CA (a constraint on one of them would
// vouch for a whole public zone).
var publicTLDs = map[string]bool{"com": true, "net": true, "org": true, "edu": true, "gov": true, "mil": true, "int": true,
	"io": true, "dev": true, "app": true, "cloud": true, "info": true, "biz": true, "co": true, "uk": true, "de": true,
	"eu": true, "us": true, "ca": true, "au": true, "fr": true, "nl": true, "xyz": true, "online": true, "site": true}

// privateNameSuffixes are the endings of names that never exist on the public internet.
var privateNameSuffixes = []string{".local", ".lan", ".internal", ".home.arpa", ".localdomain"}

func privateDNSName(d string) bool {
	d = strings.ToLower(strings.Trim(d, "."))
	if d == "" {
		return false
	}
	if d == "localhost" || !strings.Contains(d, ".") {
		return !publicTLDs[d]
	}
	for _, s := range privateNameSuffixes {
		if strings.HasSuffix(d, s) {
			return true
		}
	}
	return false
}

func checkCAConstraints(cert *x509.Certificate, strictNames bool) error {
	if !cert.BasicConstraintsValid || cert.MaxPathLen != 0 || !cert.MaxPathLenZero {
		return errors.New("the CA is not limited to path length 0")
	}
	if !cert.PermittedDNSDomainsCritical || len(cert.PermittedIPRanges) == 0 {
		return errors.New("the CA has no critical name constraint with address ranges")
	}
	var private []*net.IPNet
	for _, c := range caPrivateRanges {
		_, n, _ := net.ParseCIDR(c)
		private = append(private, n)
	}
	for _, r := range cert.PermittedIPRanges {
		ones, bits := r.Mask.Size()
		if bits == 0 {
			return errors.New("the CA has an invalid address range")
		}
		single := ones == bits
		inside := false
		for _, p := range private {
			po, _ := p.Mask.Size()
			if p.Contains(r.IP) && ones >= po && len(r.IP) == len(p.IP) {
				inside = true
			}
		}
		if !inside && !single {
			return fmt.Errorf("the CA may vouch for the address range %s, which is not a private range", r.String())
		}
	}
	if len(cert.PermittedDNSDomains) == 0 {
		return errors.New("the CA has no name constraint for names")
	}
	if strictNames {
		for _, d := range cert.PermittedDNSDomains {
			if !privateDNSName(d) {
				return fmt.Errorf("the CA may vouch for the name %q, which is not a private name", d)
			}
		}
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || len(cert.UnknownExtKeyUsage) != 0 {
		return errors.New("the CA must be limited to server certificates (serverAuth)")
	}
	return nil
}

// loadCA reads the CA from dir. missing is true when neither file exists.
func loadCA(dir string) (ca *CA, missing bool, err error) {
	c, err1 := os.ReadFile(filepath.Join(dir, CACertName))
	k, err2 := os.ReadFile(filepath.Join(dir, CAKeyName))
	if os.IsNotExist(err1) && os.IsNotExist(err2) {
		return nil, true, errors.New("no CA")
	}
	if err1 != nil && !os.IsNotExist(err1) {
		return nil, false, &readErr{err1}
	}
	if err2 != nil && !os.IsNotExist(err2) {
		return nil, false, &readErr{err2}
	}
	if err1 != nil || err2 != nil {
		return nil, false, errors.New("only one of the two CA files is there")
	}
	// the own CA of this machine may carry a longer host name than the strict rules allow (older version): keep it
	ca, err = parseCAPair(c, k, false)
	return ca, false, err
}

type readErr struct{ error }

// LoadCA reads the CA from dir. ok is false when there is none (or it is unusable).
func LoadCA(dir string) (*CA, bool) {
	ca, _, err := loadCA(dir)
	return ca, err == nil
}

// ReadCACertPEM returns only the public CA certificate of a web UI folder (never the key), or nil.
func ReadCACertPEM(webuiDir string) []byte {
	b, err := os.ReadFile(filepath.Join(CADirFor(webuiDir), CACertName))
	if err != nil {
		return nil
	}
	if blk, _ := pem.Decode(b); blk == nil || blk.Type != "CERTIFICATE" {
		return nil
	}
	return b
}

// CAFingerprint is the SHA-256 fingerprint (AA:BB:...) of the CA certificate.
func (c *CA) Fingerprint() string { return Fingerprint(c.Cert) }

// PermittedNets returns the IP ranges the CA is limited to.
func (c *CA) PermittedNets() []*net.IPNet { return c.Cert.PermittedIPRanges }

// Permits reports whether the CA's name constraints allow the address.
func (c *CA) PermitsIP(ip net.IP) bool {
	for _, n := range c.Cert.PermittedIPRanges {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// PermitsDNS reports whether the CA's name constraints allow the DNS name (the constraint matches the name and its sub names).
func (c *CA) PermitsDNS(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, d := range c.Cert.PermittedDNSDomains {
		d = strings.ToLower(strings.TrimPrefix(d, "."))
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

func newCA(dir string) (*CA, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	var nets []*net.IPNet
	for _, c := range caPrivateRanges {
		_, n, _ := net.ParseCIDR(c)
		nets = append(nets, n)
	}
	// Only the private ranges: a public or cloud address can be handed to somebody else later, so it is never vouched for.
	// DNS names: localhost and the first label of this machine's name (or the whole name when it ends in .local, .lan, ...).
	names, _ := LocalIdentities()
	dns := []string{"localhost"}
	for _, n := range names {
		if n == "localhost" {
			continue
		}
		if privateDNSName(n) && strings.Contains(n, ".") {
			dns = append(dns, n)
			continue
		}
		first := strings.SplitN(n, ".", 2)[0]
		if privateDNSName(first) && first != "localhost" {
			dns = append(dns, first)
		}
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber:                serial,
		Subject:                     pkix.Name{CommonName: CAName, Organization: []string{"Dunree Web UI"}},
		NotBefore:                   now.Add(-1 * time.Hour),
		NotAfter:                    now.Add(CAValidity),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		PermittedIPRanges:           nets,
		PermittedDNSDomains:         dns,
		PermittedDNSDomainsCritical: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	keyDer, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	os.Chmod(dir, 0700)
	crtPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer})
	if err := writeAtomic(filepath.Join(dir, CAKeyName), keyPEM, 0600); err != nil {
		return nil, err
	}
	if err := writeAtomic(filepath.Join(dir, CACertName), crtPEM, 0644); err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: priv, PEM: crtPEM}, nil
}

// LoadOrCreateCA returns the CA in dir. A new one is made only when there is none. When the files are there but
// unusable (damaged, expired, half missing) they are moved to webui-ca.bad-<time> next to the folder and a loud
// warning is logged before a new CA is made; when they cannot be read at all, nothing is replaced and an error is returned.
// created is true for a new CA (devices have to trust it once).
func LoadOrCreateCA(dir string) (ca *CA, created bool, err error) {
	ca, missing, lerr := loadCA(dir)
	if lerr == nil {
		return ca, false, nil
	}
	if !missing {
		var re *readErr
		if errors.As(lerr, &re) {
			return nil, false, fmt.Errorf("the Dunree local CA in %s cannot be read (%v): fix the file permissions; nothing was replaced", dir, re.error)
		}
		bad := fmt.Sprintf("%s.bad-%s", filepath.Clean(dir), time.Now().UTC().Format("20060102T150405"))
		if rerr := os.Rename(dir, bad); rerr != nil {
			return nil, false, fmt.Errorf("the Dunree local CA in %s is unusable (%v) and could not be moved aside: %w", dir, lerr, rerr)
		}
		log.Printf("[webui-tls] WARNING: the Dunree local CA was unusable (%v). It was moved to %s and a NEW CA is made; every device has to trust the new one once.", lerr, bad)
	}
	ca, err = newCA(dir)
	return ca, true, err
}

// ReplaceCA makes a new CA (the old key is destroyed; only the old public certificate is kept as ca.crt.old-<time>
// outside the folder). Every device has to trust the new CA once.
func ReplaceCA(dir string) (*CA, error) {
	old := filepath.Join(dir, CACertName)
	if b, err := os.ReadFile(old); err == nil {
		os.WriteFile(fmt.Sprintf("%s.old-%s", filepath.Clean(dir), time.Now().UTC().Format("20060102T150405")), b, 0644)
	}
	os.Remove(filepath.Join(dir, CAKeyName))
	os.Remove(old)
	return newCA(dir)
}

func randSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// leafIdentities are the names and addresses the server certificate gets: everything this machine can be reached by
// (and the extra addresses, for example the floating IP) that the CA is allowed to vouch for.
func (c *CA) leafIdentities(extra []net.IP) ([]string, []net.IP) {
	names, ips := LocalIdentities()
	var dn []string
	for _, n := range names {
		if c.PermitsDNS(n) {
			dn = append(dn, n)
		}
	}
	seen := map[string]bool{}
	var out []net.IP
	for _, ip := range append(append([]net.IP{}, ips...), extra...) {
		if ip == nil || seen[ip.String()] || !c.PermitsIP(ip) {
			continue
		}
		seen[ip.String()] = true
		out = append(out, ip)
	}
	return dn, out
}

func (c *CA) signLeaf(priv crypto.Signer, pub crypto.PublicKey, extra []net.IP) ([]byte, error) {
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	names, ips := c.leafIdentities(extra)
	cn := "localhost"
	if h, err := os.Hostname(); err == nil && h != "" && c.PermitsDNS(h) {
		cn = h
	}
	now := time.Now()
	notAfter := now.Add(LeafValidity)
	if notAfter.After(c.Cert.NotAfter) {
		notAfter = c.Cert.NotAfter
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Dunree Web UI"}},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              names,
		IPAddresses:           ips,
	}
	return x509.CreateCertificate(rand.Reader, tpl, c.Cert, pub, c.Key)
}

// leafGood reports whether the server certificate is signed by this CA, is not near its end, and still covers
// every address and name of the machine that the CA may vouch for.
func (c *CA) leafGood(leaf *x509.Certificate, extra []net.IP, now time.Time) bool {
	if leaf == nil || now.Before(leaf.NotBefore) || now.Add(LeafRenewBefore).After(leaf.NotAfter) {
		return false
	}
	if leaf.CheckSignatureFrom(c.Cert) != nil || !bytes.Equal(leaf.RawIssuer, c.Cert.RawSubject) {
		return false
	}
	names, ips := c.leafIdentities(extra)
	for _, n := range names {
		if leaf.VerifyHostname(n) != nil {
			return false
		}
	}
	for _, ip := range ips {
		if leaf.VerifyHostname(ip.String()) != nil {
			return false
		}
	}
	return true
}

// VerifyLeaf checks that a server certificate chains to the CA the way a client would (used by tests and the self-check).
func (c *CA) VerifyLeaf(leaf *x509.Certificate, host string) error {
	pool := x509.NewCertPool()
	pool.AddCert(c.Cert)
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}
