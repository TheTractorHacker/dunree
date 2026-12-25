// Copyright (c) 2026 Foley IT. Part of Dunree, licensed under AGPL-3.0. This file is new in Dunree.

// Package sshprox is the web terminal of the admin interface: the program is the SSH client itself
// (golang.org/x/crypto/ssh) and talks to the browser over a WebSocket of the admin interface. It starts
// no other program and opens no port.
//
// A terminal is made in two steps. NewTicket, reached through a CSRF protected POST, records where to
// connect and returns a secret that works once. ServeTerminal takes that secret when the browser opens
// the WebSocket. The caller decides who may do either; this package makes sure the second step is done
// by the same account.
package sshprox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"
)

// Limits of the terminals. The values are the defaults of NewSSHProxyManager
const (
	DefaultMaxSessions = 8                //terminals waiting or open at the same time
	DefaultOpenTimeout = 60 * time.Second //a ticket that is not used by then is dropped
	DefaultIdleTimeout = 30 * time.Minute //an open terminal with no traffic in either direction
)

// Target is where a terminal connects to. All of it is checked before a ticket is made
type Target struct {
	Username string
	Host     string //as typed: names the host in the title and in the known hosts file
	Port     int
	DialAddr string //checked IP address to connect to instead of Host ("": Host)
}

// ErrTooMany is returned by NewTicket when the limit is reached
var ErrTooMany = errors.New("Too many terminals are open. Close one and try again.")

// Manager keeps the terminals of the program
type Manager struct {
	KnownHostsFile string //host keys the administrator accepted ("": asked every time)
	MaxSessions    int
	OpenTimeout    time.Duration
	IdleTimeout    time.Duration
	CheckEvery     time.Duration //how often an open terminal asks whether its account is still signed in

	mu      sync.Mutex
	waiting map[string]*ticket
	open    map[*session]struct{}
	closed  bool
}

type ticket struct {
	owner  string
	target Target
	timer  *time.Timer
}

func NewSSHProxyManager() *Manager {
	return &Manager{
		MaxSessions: DefaultMaxSessions,
		OpenTimeout: DefaultOpenTimeout,
		IdleTimeout: DefaultIdleTimeout,
		CheckEvery:  2 * time.Second,
		waiting:     map[string]*ticket{},
		open:        map[*session]struct{}{},
	}
}

// NewTicket records a terminal for owner (the account name) and returns the one-time secret for it
func (m *Manager) NewTicket(owner string, t Target) (string, error) {
	if err := ValidateUsernameAndRemoteAddr(t.Username, t.Host); err != nil {
		return "", err
	}
	if t.Port < 1 || t.Port > 65535 {
		return "", errors.New("invalid port number given")
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return "", errors.New("the program is shutting down")
	}
	if len(m.waiting)+len(m.open) >= m.MaxSessions {
		return "", ErrTooMany
	}
	tk := &ticket{owner: owner, target: t}
	tk.timer = time.AfterFunc(m.OpenTimeout, func() {
		m.mu.Lock()
		delete(m.waiting, id)
		m.mu.Unlock()
	})
	m.waiting[id] = tk
	return id, nil
}

// take uses up a ticket of owner. Another account's ticket is neither returned nor used up
func (m *Manager) take(id, owner string, s *session) (Target, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tk, ok := m.waiting[id]
	if !ok || tk.owner != owner || m.closed {
		return Target{}, false
	}
	tk.timer.Stop()
	delete(m.waiting, id)
	m.open[s] = struct{}{}
	return tk.target, true
}

func (m *Manager) done(s *session) {
	m.mu.Lock()
	delete(m.open, s)
	m.mu.Unlock()
}

// Sessions is the number of terminals waiting to be opened and open
func (m *Manager) Sessions() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.waiting) + len(m.open)
}

// Close ends every terminal, when the program stops
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	for id, tk := range m.waiting {
		tk.timer.Stop()
		delete(m.waiting, id)
	}
	for s := range m.open {
		s.cancel()
	}
}

// Access is what the caller knows about the request that opens a terminal
type Access struct {
	Owner        string                   //account of the request
	OriginOK     func(*http.Request) bool //the page that opens the socket belongs to the admin interface
	StillAllowed func() bool              //asked while the terminal is open (signed out, role changed); nil: always
}

func logf(format string, args ...any) {
	log.Printf("[webssh] "+format, args...)
}

// ServeTerminal opens the terminal of ticket id on the WebSocket of r and returns when it has ended
func (m *Manager) ServeTerminal(w http.ResponseWriter, r *http.Request, id string, a Access) {
	if a.OriginOK == nil || !a.OriginOK(r) {
		http.Error(w, "Forbidden - the terminal can only be opened from a page of this admin interface", http.StatusForbidden)
		return
	}
	s := &session{manager: m, cols: 80, rows: 24}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	defer s.cancel()
	target, ok := m.take(id, a.Owner, s)
	if ok {
		defer m.done(s)
	}
	s.serve(w, r, target, ok, a.StillAllowed)
}
