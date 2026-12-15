package tlscert

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func loadPair(t *testing.T, dir string) (*x509.Certificate, tls.Certificate) {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "localhost.pem"), filepath.Join(dir, "localhost.key"))
	if err != nil {
		t.Fatalf("the pair does not load: %v", err)
	}
	c, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return c, pair
}

func TestFirstStartMakesAPlaceholderPairOfItsOwn(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	for _, d := range []string{a, b} {
		made, err := ensurePlaceholderCert(d)
		if err != nil || !made {
			t.Fatalf("made=%v err=%v", made, err)
		}
	}
	ca, _ := loadPair(t, a)
	if len(ca.DNSNames) == 0 || ca.DNSNames[0] != "localhost" {
		t.Fatalf("names: %v", ca.DNSNames)
	}
	if fileSum(filepath.Join(a, "localhost.key")) == fileSum(filepath.Join(b, "localhost.key")) {
		t.Fatal("two installs got the same key")
	}
	if fileSum(filepath.Join(a, "localhost.key")) == shippedPlaceholderKeySum {
		t.Fatal("the old built-in key came back")
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(filepath.Join(a, "localhost.key"))
		if st.Mode().Perm() != 0600 {
			t.Fatalf("key mode %v", st.Mode().Perm())
		}
	}
	// a second start keeps it
	before := fileSum(filepath.Join(a, "localhost.key"))
	if made, err := ensurePlaceholderCert(a); err != nil || made {
		t.Fatalf("second start made=%v err=%v", made, err)
	}
	if fileSum(filepath.Join(a, "localhost.key")) != before {
		t.Fatal("an existing pair was replaced")
	}
}

// The pair older versions built in is public: it is replaced, but a pair somebody put there is kept.
func TestOldBuiltInPairIsReplacedAndOwnPairKept(t *testing.T) {
	// stand in for the old built-in files: a generated pair whose checksums are registered as the shipped ones
	oldCert, oldKey, _ := newPlaceholderPair(time.Now())
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "localhost.key"), oldKey, 0600)
	os.WriteFile(filepath.Join(d, "localhost.pem"), oldCert, 0644)
	keySum, certSum := shippedPlaceholderKeySum, shippedPlaceholderCertSum
	defer func() { shippedPlaceholderKeySum, shippedPlaceholderCertSum = keySum, certSum }()
	shippedPlaceholderKeySum, shippedPlaceholderCertSum = fileSum(filepath.Join(d, "localhost.key")), fileSum(filepath.Join(d, "localhost.pem"))
	made, err := ensurePlaceholderCert(d)
	if err != nil || !made {
		t.Fatalf("old pair was not replaced: made=%v err=%v", made, err)
	}
	loadPair(t, d)
	if fileSum(filepath.Join(d, "localhost.key")) == shippedPlaceholderKeySum {
		t.Fatal("still the old key")
	}
	// a pair of the operator's own (any other checksum) stays
	own := t.TempDir()
	c, k, _ := newPlaceholderPair(time.Now())
	os.WriteFile(filepath.Join(own, "localhost.pem"), c, 0644)
	os.WriteFile(filepath.Join(own, "localhost.key"), k, 0600)
	if made, _ := ensurePlaceholderCert(own); made {
		t.Fatal("an operator's own pair was replaced")
	}
	// a half pair is completed with a new whole pair
	half := t.TempDir()
	os.WriteFile(filepath.Join(half, "localhost.pem"), c, 0644)
	if made, _ := ensurePlaceholderCert(half); !made {
		t.Fatal("a missing key was not repaired")
	}
	loadPair(t, half)
}

func TestNewManagerHasNoBuiltInKey(t *testing.T) {
	d := t.TempDir()
	if _, err := NewManagerWithTmp(filepath.Join(d, "certs"), filepath.Join(d, "tmp"), nil); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(d, "tmp", "localhost.key"))
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		t.Fatal("no key written")
	}
	if fileSum(filepath.Join(d, "tmp", "localhost.key")) == shippedPlaceholderKeySum {
		t.Fatal("the built-in key was written")
	}
}
