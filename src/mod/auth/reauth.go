package auth

import (
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"
)

/*
	Password re-check for actions that must not happen just because a browser tab was left open (removing software from
	the server). The caller passes the request (its session says who is signed in) and the password the person typed
	again. The check is the sign-in check (Argon2id, same code path, constant-time compare inside VerifyPassword).

	Wrong passwords are counted per account: reauthMaxFails in reauthWindow lock the check for the rest of the window
	(a right password does not help while locked), every failure also goes to OnLoginFailure (the auto-ban of the
	client address) and to the audit log (reauth.failed, reauth.locked), a success is audited too (reauth.ok).
	API tokens and -noauth have no session and therefore cannot pass.
*/

const (
	reauthMaxFails = 5
	reauthWindow   = 10 * time.Minute
)

// ErrReauthNoSession is returned when the request has no signed-in account (API token, -noauth)
var ErrReauthNoSession = errors.New("this action needs a signed-in account with a password; sign in with your Dunree account in the browser")

type reauthState struct {
	fails int
	first time.Time
}

var reauthMu sync.Mutex
var reauthByUser = map[string]*reauthState{}

// ConfirmPassword checks the password of the signed-in account again. purpose is a short audit label ("crowdsec.uninstall").
func (a *AuthAgent) ConfirmPassword(r *http.Request, password, purpose string) error {
	return a.confirmPasswordAt(r, password, purpose, time.Now())
}

func (a *AuthAgent) confirmPasswordAt(r *http.Request, password, purpose string, now time.Time) error {
	username, ok := a.sessionUser(r)
	if !ok {
		return ErrReauthNoSession
	}
	reauthMu.Lock()
	st := reauthByUser[username]
	if st != nil && now.Sub(st.first) > reauthWindow {
		delete(reauthByUser, username)
		st = nil
	}
	if st != nil && st.fails >= reauthMaxFails {
		wait := reauthWindow - now.Sub(st.first)
		reauthMu.Unlock()
		a.Audit(username, "reauth.locked", purpose, clientAddr(r), "too many wrong passwords")
		return errors.New("too many wrong passwords; try again in " + strconv.Itoa(int(wait/time.Minute)+1) + " minutes")
	}
	reauthMu.Unlock()
	if password == "" {
		return errors.New("enter your password")
	}
	if good, _ := a.ValidateUsernameAndPasswordWithReason(username, password); !good {
		reauthMu.Lock()
		if reauthByUser[username] == nil {
			reauthByUser[username] = &reauthState{first: now}
		}
		reauthByUser[username].fails++
		reauthMu.Unlock()
		a.Audit(username, "reauth.failed", purpose, clientAddr(r), "wrong password")
		if a.OnLoginFailure != nil {
			a.OnLoginFailure(r, username)
		}
		return errors.New("that is not your password")
	}
	reauthMu.Lock()
	delete(reauthByUser, username)
	reauthMu.Unlock()
	a.Audit(username, "reauth.ok", purpose, clientAddr(r), "")
	return nil
}
