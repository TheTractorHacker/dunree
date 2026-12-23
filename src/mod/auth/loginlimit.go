// Copyright (c) 2026 Foley IT. Part of Dunree, licensed under AGPL-3.0. This file is new in Dunree.

package auth

/*
	loginlimit.go

	Always-on brake on password guessing against the admin login and "change my password". It needs no
	settings and keeps its counters in memory only.

	Per client address: after loginIPFailures wrong passwords within loginWindow the address has to wait,
	one minute at first and twice as long each further time, at most loginMaxWait. A successful login
	forgets the address.

	Per account: after loginUserFailures wrong passwords within loginWindow (guessing spread over many
	addresses) the account only accepts attempts from addresses that have logged in to it before, so the
	owner is not locked out of the panel by somebody else's guessing.

	The automatic ban (Access > Auto-ban) still works on top of this when it is switched on.
*/

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	loginIPFailures   = 10
	loginUserFailures = 50
	loginWindow       = 15 * time.Minute
	loginFirstWait    = time.Minute
	loginMaxWait      = 15 * time.Minute
	loginMaxEntries   = 10000

	//TooManyLoginsMessage is what a throttled person reads
	TooManyLoginsMessage = "Too many wrong passwords. Wait a few minutes, then try again."
)

type loginCounter struct {
	failures []time.Time
	until    time.Time
	strikes  int
}

type loginLimiter struct {
	mu    sync.Mutex
	ips   map[string]*loginCounter
	users map[string]*loginCounter
	known map[string]bool //"user\x00address" that logged in successfully
}

// loginAddress is the address the brake counts on. A reverse proxy on this machine (the panel published
// through a proxy rule) arrives from loopback: there the last X-Forwarded-For entry, which that proxy
// wrote, names the visitor, so one visitor's guessing does not stop everybody else.
func loginAddress(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			parts := strings.Split(xff[len(xff)-1], ",")
			if last := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); last != nil {
				return prefixOf(last)
			}
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		return prefixOf(ip)
	}
	return host
}

// prefixOf counts an IPv6 client by its /64
func prefixOf(ip net.IP) string {
	if ip.To4() == nil && !ip.IsLoopback() {
		return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	return ip.String()
}

func recent(c *loginCounter, now time.Time) int {
	i := 0
	for i < len(c.failures) && now.Sub(c.failures[i]) > loginWindow {
		i++
	}
	c.failures = c.failures[i:]
	return len(c.failures)
}

// allow reports whether a password may be checked for this account and address now
func (l *loginLimiter) allow(user, addr string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if c := l.ips[addr]; c != nil && now.Before(c.until) {
		return false
	}
	if c := l.users[user]; c != nil && recent(c, now) >= loginUserFailures && !l.known[user+"\x00"+addr] {
		return false
	}
	return true
}

func (l *loginLimiter) counter(m *map[string]*loginCounter, key string, now time.Time) *loginCounter {
	if *m == nil {
		*m = map[string]*loginCounter{}
	}
	c := (*m)[key]
	if c == nil {
		if len(*m) >= loginMaxEntries {
			for k, old := range *m {
				if recent(old, now) == 0 && now.After(old.until) {
					delete(*m, k)
				}
			}
			for k := range *m { //still full: forget any one entry
				if len(*m) < loginMaxEntries {
					break
				}
				delete(*m, k)
			}
		}
		c = &loginCounter{}
		(*m)[key] = c
	}
	return c
}

// failed records a wrong password. It reports true when the address starts to wait because of it.
func (l *loginLimiter) failed(user, addr string, userExists bool, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if userExists {
		c := l.counter(&l.users, user, now)
		recent(c, now)
		if len(c.failures) < loginUserFailures {
			c.failures = append(c.failures, now)
		} else {
			c.failures = append(c.failures[1:], now)
		}
	}
	c := l.counter(&l.ips, addr, now)
	recent(c, now)
	c.failures = append(c.failures, now)
	if len(c.failures) < loginIPFailures {
		return false
	}
	wait := loginFirstWait << min(c.strikes, 4)
	if wait > loginMaxWait {
		wait = loginMaxWait
	}
	c.strikes++
	c.until = now.Add(wait)
	c.failures = c.failures[:0]
	return true
}

func (l *loginLimiter) succeeded(user, addr string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.ips, addr)
	if l.known == nil || len(l.known) >= loginMaxEntries {
		l.known = map[string]bool{}
	}
	l.known[user+"\x00"+addr] = true
}
