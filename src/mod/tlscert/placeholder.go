package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

/*
	The placeholder certificate.

	Dunree answers a TLS handshake for a name it has no certificate for with a placeholder certificate, so that the
	connection can be told "no such site" instead of failing at the TLS level. Before beta.10 every install got the
	SAME placeholder key pair, which was built into the program (and is public, because the program is). The pair is
	only ever shown for names that have no certificate and no real site hangs off it, so nothing secret was at stake,
	but a private key that everybody has is not something to ship.

	Now each install makes its own pair at the first start (ECDSA P-256, valid for ten years, names: localhost and the
	loopback addresses). An install that still has the old built-in pair in its tmp folder gets a new one at the next
	start: the old files are recognised by their checksum and replaced. A pair the operator put there themselves
	(any other checksum) is left alone.
*/

const (
	placeholderFile = "localhost.pem"
	placeholderKey  = "localhost.key"
)

// sha256 of the key and certificate files that older versions had built into the program (only the checksums are
// kept: the key itself is no longer in the repository). Variables so that a test can stand in for the old files.
var (
	shippedPlaceholderKeySum  = "b93e219f5531dd44f9f9bfe7530edb9542e2c81edcb71dda0ae1ba6c95d7e140"
	shippedPlaceholderCertSum = "3043a7ce6b1ab2a7aa14d721a324daf21dd7d6ed72056cadcd1725ded6894567"
)

func fileSum(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// ensurePlaceholderCert makes sure tmpFolder holds a placeholder certificate and key that belong to this install.
// It reports whether it wrote a new pair.
func ensurePlaceholderCert(tmpFolder string) (bool, error) {
	pub := filepath.Join(tmpFolder, placeholderFile)
	pri := filepath.Join(tmpFolder, placeholderKey)
	_, pubErr := os.Stat(pub)
	_, priErr := os.Stat(pri)
	if pubErr == nil && priErr == nil &&
		fileSum(pri) != shippedPlaceholderKeySum && fileSum(pub) != shippedPlaceholderCertSum {
		return false, nil //a pair is there and it is not the one that was built in
	}
	certPEM, keyPEM, err := newPlaceholderPair(time.Now())
	if err != nil {
		return false, err
	}
	// key first: a certificate without its key is never left behind
	if err := writeFileWithMode(tmpFolder, placeholderKey, keyPEM, defaultPrivateKeyFileMode); err != nil {
		return false, err
	}
	if err := writeFileWithMode(tmpFolder, placeholderFile, certPEM, defaultPublicCertFileMode); err != nil {
		return false, err
	}
	return true, nil
}

func newPlaceholderPair(now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, nil, err
	}
	tpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Dunree placeholder certificate", Organization: []string{"Dunree"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
	return certPEM, keyPEM, nil
}
