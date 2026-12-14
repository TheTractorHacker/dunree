package dnscleanup

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

/*
	The own API token (used when the administrator does not reuse an ACME profile) is stored the way the CrowdSec key
	and the AI assistant key are: AES-256-GCM sealed under a random per-install master key, both files mode 0600 in
	conf/dnscleanup/, both excluded from configuration exports (IsSecretFile, mod/confpack/classify.go). The token is
	never part of a setting, never returned by an API and never logged.
*/

const (
	// DirName is the folder below the conf folder
	DirName     = "dnscleanup"
	keyFileName = "dnscleanup.key"
	sealedFile  = "token.sealed"
	sealAAD     = "dunree-dnscleanup-token-v1"
)

// ErrTampered is returned when the sealed token cannot be authenticated
var ErrTampered = errors.New("the stored DNS token cannot be decrypted (file modified or from another install); enter the token again")

// IsSecretFile tells the configuration backup which files under the conf folder are never exported (rel is relative to conf)
func IsSecretFile(rel string) bool {
	rel = strings.TrimPrefix(filepath.ToSlash(rel), "./")
	return rel == DirName+"/"+keyFileName || rel == DirName+"/"+sealedFile
}

// Vault holds the sealed token
type Vault struct {
	dir string
	mu  sync.Mutex
}

// NewVault uses dir (created 0700 when missing)
func NewVault(dir string) *Vault { return &Vault{dir: dir} }

func (v *Vault) masterKey(create bool) ([]byte, error) {
	p := filepath.Join(v.dir, keyFileName)
	if b, err := os.ReadFile(p); err == nil {
		k, derr := hex.DecodeString(strings.TrimSpace(string(b)))
		if derr == nil && len(k) == 32 {
			return k, nil
		}
		if !create {
			return nil, ErrTampered
		}
	} else if !create {
		return nil, err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(p, []byte(hex.EncodeToString(k)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

func gcmFor(k []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// ValidToken checks the shape of a token (no spaces or control characters, at most 512 bytes)
func ValidToken(s string) error {
	if s == "" || len(s) > 512 {
		return errors.New("invalid API token (empty or longer than 512 characters)")
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return errors.New("invalid API token (it must not contain spaces or control characters)")
		}
	}
	return nil
}

// Set seals and stores the token
func (v *Vault) Set(token string) error {
	token = strings.TrimSpace(token)
	if err := ValidToken(token); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	mk, err := v.masterKey(true)
	if err != nil {
		return err
	}
	g, err := gcmFor(mk)
	if err != nil {
		return err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	blob := g.Seal(nonce, nonce, []byte(token), []byte(sealAAD))
	return writeFileAtomic(filepath.Join(v.dir, sealedFile), []byte(base64.StdEncoding.EncodeToString(blob)), 0o600)
}

// Clear removes the stored token
func (v *Vault) Clear() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	err := os.Remove(filepath.Join(v.dir, sealedFile))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// Get returns the plain token; ok is false when none is stored. Callers must never log or return it.
func (v *Vault) Get() (token string, ok bool, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	raw, err := os.ReadFile(filepath.Join(v.dir, sealedFile))
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, err
	}
	blob, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return "", true, ErrTampered
	}
	mk, err := v.masterKey(false)
	if err != nil {
		return "", true, ErrTampered
	}
	g, err := gcmFor(mk)
	if err != nil || len(blob) < g.NonceSize()+g.Overhead() {
		return "", true, ErrTampered
	}
	pt, err := g.Open(nil, blob[:g.NonceSize()], blob[g.NonceSize():], []byte(sealAAD))
	if err != nil {
		return "", true, ErrTampered
	}
	return string(pt), true, nil
}

// IsSet reports whether a token file exists (without decrypting it)
func (v *Vault) IsSet() bool {
	_, err := os.Stat(filepath.Join(v.dir, sealedFile))
	return err == nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	_ = tmp.Chmod(perm)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
