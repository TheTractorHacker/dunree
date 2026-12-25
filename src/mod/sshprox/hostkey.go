// Copyright (c) 2026 Foley IT. Part of Dunree, licensed under AGPL-3.0. This file is new in Dunree.

package sshprox

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

/*
	Host keys

	The key of the server is compared with the known hosts file before any credential is sent. A new
	server has to be accepted by the administrator once; a changed key is always refused.
*/

var (
	errHostKeyChanged = errors.New("the host key differs from the one on record")
	errHostKeyRefused = errors.New("the host key was not accepted")
)

// knownHostsMu serializes access to the known hosts file
var knownHostsMu sync.Mutex

// hostKeyCallback verifies the key of the server against file. confirm asks the administrator about a
// server that is not on record and returns true only on an explicit approval. It runs during the key
// exchange, before any authentication.
func hostKeyCallback(file string, confirm func(host, keyType, fingerprint string) bool) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		if file != "" {
			known, err := checkKnownHost(file, hostname, remote, key)
			if err != nil || known {
				return err
			}
		}
		//The lock is not held while the question is open, so it does not block other terminals
		if !confirm(hostname, key.Type(), ssh.FingerprintSHA256(key)) {
			return errHostKeyRefused
		}
		if file == "" {
			return nil
		}
		knownHostsMu.Lock()
		defer knownHostsMu.Unlock()
		//Another terminal may have recorded a key meanwhile
		known, err := checkKnownHostLocked(file, hostname, remote, key)
		if err != nil || known {
			return err
		}
		f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0600)
		if err != nil {
			return fmt.Errorf("unable to save the host key: %w", err)
		}
		defer f.Close()
		if _, err := f.WriteString(knownhosts.Line([]string{knownhosts.Normalize(hostname)}, key) + "\n"); err != nil {
			return fmt.Errorf("unable to save the host key: %w", err)
		}
		logf("trusted new host key for %s (%s %s)", hostname, key.Type(), ssh.FingerprintSHA256(key))
		return nil
	}
}

// checkKnownHost reports whether key is on record for hostname: an error for a different or revoked
// key, (false, nil) for a server that is not on record
func checkKnownHost(file, hostname string, remote net.Addr, key ssh.PublicKey) (bool, error) {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()
	return checkKnownHostLocked(file, hostname, remote, key)
}

func checkKnownHostLocked(file, hostname string, remote net.Addr, key ssh.PublicKey) (bool, error) {
	check, err := openKnownHosts(file)
	if err != nil {
		return false, err
	}
	err = check(hostname, remote, key)
	if err == nil {
		return true, nil
	}
	var keyErr *knownhosts.KeyError
	if !errors.As(err, &keyErr) {
		return false, err //revoked key or another failure
	}
	if len(keyErr.Want) > 0 {
		logf("host key mismatch for %s, presented %s %s", hostname, key.Type(), ssh.FingerprintSHA256(key))
		return false, errHostKeyChanged
	}
	return false, nil
}

func openKnownHosts(file string) (ssh.HostKeyCallback, error) {
	if _, err := os.Stat(file); err != nil {
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			return nil, fmt.Errorf("unable to prepare the known hosts file: %w", err)
		}
		f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return nil, fmt.Errorf("unable to prepare the known hosts file: %w", err)
		}
		f.Close()
	}
	check, err := knownhosts.New(file)
	if err != nil {
		return nil, fmt.Errorf("unable to read the known hosts file: %w", err)
	}
	return check, nil
}

// knownKeyAlgorithms is the list of host key algorithms to ask hostname for when keys of it are on
// record (nil: no preference). Without it a server that has keys of several types could present one
// that is not on record and look like a changed server.
func knownKeyAlgorithms(file, hostname string, remote net.Addr) []string {
	if file == "" {
		return nil
	}
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()
	check, err := openKnownHosts(file)
	if err != nil {
		return nil
	}
	//a key that cannot be on record makes the check list the keys that are
	probe, err := ssh.NewPublicKey(ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)))
	if err != nil {
		return nil
	}
	var keyErr *knownhosts.KeyError
	if !errors.As(check(hostname, remote, probe), &keyErr) {
		return nil
	}
	var algos []string
	for _, k := range keyErr.Want {
		if t := k.Key.Type(); t == ssh.KeyAlgoRSA {
			algos = append(algos, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA)
		} else {
			algos = append(algos, t)
		}
	}
	return algos
}
