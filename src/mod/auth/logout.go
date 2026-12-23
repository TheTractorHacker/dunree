// Copyright (c) 2026 Foley IT. Part of Dunree, licensed under AGPL-3.0. This file is new in Dunree.

package auth

/*
	logout.go

	The admin session is a signed cookie, so clearing it in one browser leaves every copy of it working.
	Each session therefore carries a random id, and signing out records that id (table "auth",
	key revoked/<id> = expiry) until the session would have expired anyway. A session issued before ids
	existed has none: signing it out ends all sessions of the account instead.

	The list is per server: on a second cluster node a copied cookie lives until it expires.
*/

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"unicode"
)

const (
	maxUsernameLength = 64
	maxPasswordLength = 1024
	maxLoginBody      = 64 << 10
	revokedPrefix     = "revoked/"
)

type revocations struct {
	mu sync.RWMutex
	m  map[string]int64 //session id -> expiry (unix), loaded on first use
}

func newSessionID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("auth: no random source for a session id: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func (a *AuthAgent) loadRevoked() {
	if a.revoked.m != nil {
		return
	}
	a.revoked.m = map[string]int64{}
	if a.Database == nil {
		return
	}
	entries, _ := a.Database.ListTable("auth")
	for _, kv := range entries {
		if id, ok := strings.CutPrefix(string(kv[0]), revokedPrefix); ok {
			var exp int64
			if a.Database.Read("auth", string(kv[0]), &exp) == nil {
				a.revoked.m[id] = exp
			}
		}
	}
}

func (a *AuthAgent) isRevoked(sid string) bool {
	a.revoked.mu.RLock()
	m := a.revoked.m
	_, gone := m[sid]
	a.revoked.mu.RUnlock()
	if m != nil {
		return gone
	}
	a.revoked.mu.Lock()
	defer a.revoked.mu.Unlock()
	a.loadRevoked()
	_, gone = a.revoked.m[sid]
	return gone
}

// revokeSession ends the session of r on the server
func (a *AuthAgent) revokeSession(r *http.Request, username string) {
	session, err := a.SessionStore.Get(r, a.SessionName)
	if err != nil {
		return
	}
	sid, _ := session.Values["sid"].(string)
	if sid == "" {
		if username != "" {
			a.bumpSession(username)
		}
		return
	}
	now := a.timeNow()
	exp, ok := session.Values["exp"].(int64)
	if !ok {
		exp = now.Unix() + sessionStoreMaxAge
	}
	//a sliding session may have been re-issued with a later expiry than this copy says
	if latest := now.Add(a.SessionSettings().Lifetime(true)).Unix(); a.SessionSettings().SlidingExtend && latest > exp {
		exp = latest
	}
	a.revoked.mu.Lock()
	defer a.revoked.mu.Unlock()
	a.loadRevoked()
	a.revoked.m[sid] = exp
	a.Database.Write("auth", revokedPrefix+sid, exp)
	for id, until := range a.revoked.m {
		if until < now.Unix() {
			delete(a.revoked.m, id)
			a.Database.Delete("auth", revokedPrefix+id)
		}
	}
}

var dummyHashOnce = sync.OnceValue(func() string {
	sum := sha256.Sum256([]byte("no such account"))
	return HashPassword(hex.EncodeToString(sum[:]))
})

// dummyHash is a hash of the same cost as an admin's, checked when the account does not exist
func dummyHash() string { return dummyHashOnce() }

func isControl(r rune) bool { return unicode.IsControl(r) }

// logName makes a name that came from a visitor safe and short enough for a log line
func logName(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			return '?'
		}
		return r
	}, s)
	if len(s) > maxUsernameLength {
		s = strings.ToValidUTF8(s[:maxUsernameLength], "") + "..."
	}
	return s
}

// auditField caps a field of the audit trail
func auditField(s string) string {
	if len(s) > 256 {
		return strings.ToValidUTF8(s[:256], "") + "..."
	}
	return s
}
