// Copyright (c) 2026 Foley IT. Part of Dunree, licensed under AGPL-3.0. This file is new in Dunree.

// Package installkey holds the random per-install secret that signs the session cookies a visitor
// gets (CAPTCHA pass, load balancer stickiness, OAuth2 / OIDC login, admin CSRF cookie).
//
// Those keys used to be derived from the node UUID. The UUID is not a secret: it is sent to every
// upstream in X-Forwarded-Server, announced on the LAN by mDNS and shown to every signed-in user,
// so anyone who learned it could forge the cookies. The secret here is created by Dunree itself on
// the first start of a version that knows about it, with no setting to switch on, and never
// leaves this machine. Nodes that share a cluster secret keep deriving their keys from that
// instead (mod/cluster), so any node of the cluster still accepts the cookies of the others.
package installkey

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// FileName is the name of the secret in the config folder (mode 0600).
const FileName = "install_secret.key"

const secretBytes = 32

const hkdfSalt = "dunree-install-secret-v1"

var (
	mu       sync.Mutex
	fallback = map[string]string{} //folder -> in-memory secret used when the file cannot be written
)

// LoadOrCreate returns the secret (64 hex characters) kept in dir/FileName.
//
//   - A valid file is used as it is and never rewritten.
//   - A missing file is created atomically (temporary file with mode 0600, fsync, then a hard
//     link that cannot replace an existing file, so two processes that start together end up with
//     the same secret).
//   - A damaged or too short file is replaced the same way, and the replacement is logged.
//   - When nothing can be written (read-only folder, full disk) the function logs that loudly and
//     returns a random secret that lives in memory for this run: sessions then do not survive a
//     restart, but the key is never derived from anything an outsider can learn.
//
// logf may be nil. persisted tells whether the secret is on disk.
func LoadOrCreate(dir string, logf func(format string, a ...any)) (secret string, persisted bool) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	mu.Lock()
	defer mu.Unlock()

	path := filepath.Join(dir, FileName)
	existing, state := readSecret(path)
	switch state {
	case stateValid:
		tightenMode(path, logf)
		return existing, true
	case stateInvalid:
		logf("install secret: %s is damaged or too short, creating a new one. Visitors will pass the CAPTCHA again once and sticky sessions and OAuth2 / OIDC logins start over.", path)
	case stateUnreadable:
		logf("install secret: cannot read %s: the file is left alone and a temporary secret is used for this run", path)
		return memorySecret(dir, logf, "the file cannot be read"), false
	}

	fresh, err := randomSecret()
	if err != nil {
		panic("install secret: the system has no randomness: " + err.Error())
	}
	if err := writeSecret(path, fresh, state == stateInvalid); err != nil {
		logf("install secret: cannot write %s (%v). A random secret is used for this run only: CAPTCHA passes, sticky sessions and OAuth2 / OIDC logins will not survive a restart. Make the configuration folder writable to fix this.", path, err)
		return memorySecret(dir, logf, "the file cannot be written"), false
	}
	//Another process may have won the race to create the file: the file is the truth
	if again, st := readSecret(path); st == stateValid {
		if again != fresh {
			logf("install secret: another start created %s first, using that one", path)
		} else if state == stateMissing {
			logf("install secret: created %s (first start of a version with per-install session keys: visitors pass the CAPTCHA again once and sticky sessions start over)", path)
		}
		return again, true
	}
	return memorySecret(dir, logf, "the file did not read back"), false
}

func memorySecret(dir string, logf func(string, ...any), why string) string {
	if s, ok := fallback[dir]; ok {
		return s
	}
	s, err := randomSecret()
	if err != nil {
		panic("install secret: the system has no randomness: " + err.Error())
	}
	fallback[dir] = s
	logf("install secret: using a secret kept in memory only (%s)", why)
	return s
}

// Derive returns n bytes for one purpose from the secret (HKDF-SHA256, a different key per purpose).
func Derive(secret, purpose string, n int) []byte {
	k, err := hkdf.Key(sha256.New, []byte(secret), []byte(hkdfSalt), purpose, n)
	if err != nil {
		panic("install secret: hkdf failed: " + err.Error())
	}
	return k
}

// KeyMaterial is Derive as hex, for the places that take a string.
func KeyMaterial(secret, purpose string) string {
	return hex.EncodeToString(Derive(secret, purpose, 32))
}

func randomSecret() (string, error) {
	b := make([]byte, secretBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

type fileState int

const (
	stateMissing fileState = iota
	stateValid
	stateInvalid
	stateUnreadable
)

func readSecret(path string) (string, fileState) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", stateMissing
		}
		return "", stateUnreadable
	}
	s := strings.TrimSpace(string(b))
	if raw, err := hex.DecodeString(s); err != nil || len(raw) != secretBytes {
		return "", stateInvalid
	}
	return strings.ToLower(s), stateValid
}

func tightenMode(path string, logf func(string, ...any)) {
	if st, err := os.Stat(path); err == nil && st.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(path, 0o600); err != nil {
			logf("install secret: %s is readable by other users and could not be restricted: %v", path, err)
		}
	}
}

// writeSecret stores the secret atomically. replace allows overwriting a damaged file.
func writeSecret(path, secret string, replace bool) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".install_secret.*.tmp") //mode 0600
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil && !isWindowsChmod(err) {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(secret + "\n"); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if replace {
		if err := os.Rename(tmpName, path); err != nil {
			return err
		}
	} else if err := os.Link(tmpName, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil //another start won: the caller reads its file
		}
		//A file system without hard links: fall back to a rename, but only when nothing is there
		if _, statErr := os.Lstat(path); statErr == nil {
			return nil
		}
		if err := os.Rename(tmpName, path); err != nil {
			return err
		}
	}
	syncDir(dir)
	return nil
}

func isWindowsChmod(err error) bool { return os.PathSeparator == '\\' }

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync() //not supported everywhere (Windows): best effort
		d.Close()
	}
}
