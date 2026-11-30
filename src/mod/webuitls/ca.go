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
	    (10/8, 172.16/12, 192.168/16, 127/8, ::1, fc00::/7) and the addresses of the machine that made it, and for the
	    names "localhost" and the host name of that machine. A stolen CA certificate (or key) is no use against
	    a public site: a browser that honours constraints (Chrome, Brave, Edge, Firefox, Safari, Android, Windows) refuses it;
	  - the only extended key usage is serverAuth, so it cannot sign code or e-mail;
	  - path length 0: it signs server certificates, never another CA.
	The server certificate is valid 800 days (iOS accepts at most 825) and is renewed 60 days before it ends.
*/

const (
	// CADirName is the folder beside the web UI folder that holds the CA.
	CADirName    = "webui-ca"
	CACertName   = "ca.crt"
	CAKeyName    = "ca.key"
	CAName       = "Dunree local CA"
	CAValidity   = 20 * 365 * 24 * time.Hour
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

// ParseCAPair parses and checks a CA certificate and key (PEM): a CA, not expired, the key belongs to the certificate.
func ParseCAPair(crtPEM, keyPEM []byte) (*CA, error) {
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

// LoadCA reads the CA from dir. ok is false when there is none (or it is unusable).
func LoadCA(dir string) (*CA, bool) {
	c, err1 := os.ReadFile(filepath.Join(dir, CACertName))
	k, err2 := os.ReadFile(filepath.Join(dir, CAKeyName))
	if err1 != nil || err2 != nil {
		return nil, false
	}
	ca, err := ParseCAPair(c, k)
	if err != nil {
		return nil, false
	}
	return ca, true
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
	// the addresses this machine has right now are allowed too (a private address is covered already; the others are single hosts)
	names, ips := LocalIdentities()
	for _, ip := range ips {
		covered := false
		for _, n := range nets {
			if n.Contains(ip) {
				covered = true
				break
			}
		}
		if !covered && !ip.IsLinkLocalUnicast() {
			bits := 128
			if ip.To4() != nil {
				ip, bits = ip.To4(), 32
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	// DNS names: only localhost and this machine's name (a name is not needed to install the app; addresses are what matters)
	dns := []string{"localhost"}
	for _, n := range names {
		if n != "localhost" {
			dns = append(dns, n)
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

// LoadOrCreateCA returns the CA in dir, making a new one when there is none or the files are unusable.
// created is true for a new CA (devices have to trust it once).
func LoadOrCreateCA(dir string) (ca *CA, created bool, err error) {
	if ca, ok := LoadCA(dir); ok {
		return ca, false, nil
	}
	ca, err = newCA(dir)
	return ca, true, err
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
