// Copyright (c) 2026 Foley IT. Part of Dunree, licensed under AGPL-3.0. This file is new in Dunree.

package auth

/*
	twofactor.go

	Two-step sign-in (TOTP, RFC 6238: the six digit codes of an authenticator app) for admin panel accounts.
	Optional per account, off until the owner of the account switches it on.

	Sign-in: the password step creates NO session. It returns a short lived challenge; only the challenge
	together with a current code (or an unused recovery code) creates the session. Both steps count on the
	login brake of loginlimit.go, and a correct password alone does not reset it.

	Storage: table "auth", key totp/<user> (twoFactorRecord). The TOTP secret has to be readable to check a
	code, so it is stored like the other secrets of this database (the session signing key is in it too: whoever
	can read sys.db can already forge sessions). Recovery codes are stored only as salted SHA-256; they carry
	80 bits of randomness, so a slow password hash adds nothing. The table is node local: it is not part of
	cluster or Fleet sync, of the configuration history or of the shareable export.

	A code is accepted once: the time step of the last accepted code is remembered.

	Locked out (phone and recovery codes lost): another admin can reset it on the Admin accounts page, or
	somebody with shell access runs "dunree -reset_2fa=<user>" with Dunree stopped (sys_reset.go).
*/

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"image/png"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/TheTractorHacker/dunree/mod/utils"
)

const (
	twoFactorPrefix = "totp/"

	totpPeriod = 30
	totpSkew   = 1 //one step before and after, for a phone clock that is a little off

	RecoveryCodeCount = 10

	challengeLifetime    = 5 * time.Minute
	challengeMaxAttempts = 5
	challengeMaxEntries  = 1000
	setupLifetime        = 15 * time.Minute

	//wrong codes per account: beyond this, codes are only checked for addresses that signed in before
	codeFailures = 10
)

var errTwoFactorOff = errors.New("two-step sign-in is not switched on for this account")

type twoFactorRecord struct {
	Secret   string
	LastStep int64    //time step of the last accepted code
	Salt     string   //hex, for the recovery code hashes
	Recovery []string //hex SHA-256(salt, code) of the unused recovery codes
	Since    int64
}

type loginChallenge struct {
	user     string
	remember bool
	ver      int
	expires  time.Time
	attempts int
}

type pendingSetup struct {
	secret  string
	expires time.Time
}

type twoFactorState struct {
	mu         sync.Mutex //also serialises the read-check-write of the records (replay, single use)
	gate       sync.Mutex //held while one code is checked and counted
	challenges map[string]*loginChallenge
	setups     map[string]pendingSetup
	codeFails  map[string][]time.Time
}

// TwoFactorEnabled reports whether signing in to this account needs a code. A record that exists but
// cannot be read still counts: the check fails closed.
func (a *AuthAgent) TwoFactorEnabled(username string) bool {
	return a.Database.KeyExists("auth", twoFactorPrefix+username)
}

func (a *AuthAgent) readTwoFactor(username string) (twoFactorRecord, error) {
	var rec twoFactorRecord
	if !a.TwoFactorEnabled(username) {
		return rec, errTwoFactorOff
	}
	if err := a.Database.Read("auth", twoFactorPrefix+username, &rec); err != nil {
		return rec, err
	}
	if rec.Secret == "" {
		return rec, errors.New("the two-step record is damaged")
	}
	return rec, nil
}

// totpStep returns the time step a code is valid for, and false when it is not valid now
func totpStep(secret, code string, now time.Time) (int64, bool) {
	if len(code) != 6 {
		return 0, false
	}
	cur := now.Unix() / totpPeriod
	for d := int64(-totpSkew); d <= totpSkew; d++ {
		want, err := totp.GenerateCodeCustom(secret, time.Unix((cur+d)*totpPeriod, 0),
			totp.ValidateOpts{Period: totpPeriod, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		if err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return cur + d, true
		}
	}
	return 0, false
}

// normaliseCode removes the spaces and dashes people type or copy
func normaliseCode(code string) string {
	return strings.ToLower(strings.NewReplacer(" ", "", "-", "", "\t", "").Replace(strings.TrimSpace(code)))
}

func recoveryHash(salt, code string) string {
	sum := sha256.Sum256([]byte(salt + "\x00" + code))
	return hex.EncodeToString(sum[:])
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("auth: no random source: " + err.Error())
	}
	return b
}

// newRecoveryCodes returns fresh codes (as shown to the person) and their salt and hashes
func newRecoveryCodes() (codes []string, salt string, hashes []string) {
	salt = hex.EncodeToString(randomBytes(16))
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	for i := 0; i < RecoveryCodeCount; i++ {
		c := strings.ToLower(enc.EncodeToString(randomBytes(10))) //16 characters, 80 bits
		codes = append(codes, c[0:4]+"-"+c[4:8]+"-"+c[8:12]+"-"+c[12:16])
		hashes = append(hashes, recoveryHash(salt, c))
	}
	return
}

// useSecondFactor checks a code or recovery code of an account and uses it up
func (a *AuthAgent) useSecondFactor(username, code string, codesAllowed bool) (recovery bool, ok bool) {
	code = normaliseCode(code)
	a.two.mu.Lock()
	defer a.two.mu.Unlock()
	rec, err := a.readTwoFactor(username)
	if err != nil {
		if a.Logger != nil && !errors.Is(err, errTwoFactorOff) {
			a.Logger.PrintAndLog("auth", "Unable to read the two-step settings of "+logName(username), err)
		}
		return false, false
	}
	if len(code) == 6 {
		if !codesAllowed {
			return false, false
		}
		step, good := totpStep(rec.Secret, code, a.timeNow())
		if !good || step <= rec.LastStep {
			return false, false
		}
		rec.LastStep = step
		if a.Database.Write("auth", twoFactorPrefix+username, rec) != nil {
			return false, false //a code that cannot be marked as used is not accepted
		}
		return false, true
	}
	if len(code) != 16 {
		return false, false
	}
	want := recoveryHash(rec.Salt, code)
	for i, h := range rec.Recovery {
		if subtle.ConstantTimeCompare([]byte(h), []byte(want)) == 1 {
			rec.Recovery = append(rec.Recovery[:i:i], rec.Recovery[i+1:]...)
			if a.Database.Write("auth", twoFactorPrefix+username, rec) != nil {
				return false, false
			}
			return true, true
		}
	}
	return false, false
}

// newChallenge records that the password of username was right. It is not a session.
func (a *AuthAgent) newChallenge(username string, remember bool) string {
	token := hex.EncodeToString(randomBytes(24))
	now := a.timeNow()
	ver := a.loadState(username).ver
	a.two.mu.Lock()
	defer a.two.mu.Unlock()
	if a.two.challenges == nil {
		a.two.challenges = map[string]*loginChallenge{}
	}
	for k, c := range a.two.challenges {
		if now.After(c.expires) {
			delete(a.two.challenges, k)
		}
	}
	for k := range a.two.challenges {
		if len(a.two.challenges) < challengeMaxEntries {
			break
		}
		delete(a.two.challenges, k)
	}
	a.two.challenges[token] = &loginChallenge{user: username, remember: remember, ver: ver, expires: now.Add(challengeLifetime)}
	return token
}

// takeAttempt returns the challenge of token and counts one attempt on it
func (a *AuthAgent) takeAttempt(token string) (loginChallenge, bool) {
	now := a.timeNow()
	a.two.mu.Lock()
	defer a.two.mu.Unlock()
	c := a.two.challenges[token]
	if c == nil {
		return loginChallenge{}, false
	}
	if now.After(c.expires) || c.attempts >= challengeMaxAttempts {
		delete(a.two.challenges, token)
		return loginChallenge{}, false
	}
	c.attempts++
	return *c, true
}

func (a *AuthAgent) codesLocked(username string, now time.Time) bool {
	a.two.mu.Lock()
	defer a.two.mu.Unlock()
	list := a.two.codeFails[username]
	n := 0
	for _, t := range list {
		if now.Sub(t) <= loginWindow {
			n++
		}
	}
	return n >= codeFailures
}

func (a *AuthAgent) codeFailed(username string, now time.Time) {
	a.two.mu.Lock()
	defer a.two.mu.Unlock()
	if a.two.codeFails == nil {
		a.two.codeFails = map[string][]time.Time{}
	}
	keep := []time.Time{now}
	for _, t := range a.two.codeFails[username] {
		if now.Sub(t) <= loginWindow && len(keep) <= codeFailures {
			keep = append(keep, t)
		}
	}
	a.two.codeFails[username] = keep
}

func (l *loginLimiter) isKnown(user, addr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.known[user+"\x00"+addr]
}

const (
	msgStartAgain = "This sign-in took too long or had too many attempts. Enter your password again."
	msgWrongCode  = "That code did not work. Use the newest code from your authenticator app, and check that the phone and this server show the right time."
)

func sendJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Cache-Control", "no-store")
	js, _ := json.Marshal(v)
	utils.SendJSONResponse(w, string(js))
}

// HandleTwoFactorLogin is the second step of a sign-in. POST challenge, code.
func (a *AuthAgent) HandleTwoFactorLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "405 - Method not allowed, use POST", http.StatusMethodNotAllowed)
		return
	}
	if a.LoginGuard != nil && !a.LoginGuard(r) {
		http.Error(w, "429 - Too many failed attempts", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)
	token, _ := utils.PostPara(r, "challenge")
	code, _ := utils.PostPara(r, "code")
	//the login notification (notifyevents.go) reads "username" from the form: only ever the account of
	//the challenge, never a name the caller sent
	if r.PostForm != nil {
		r.PostForm.Set("username", "")
	}

	c, ok := a.takeAttempt(token)
	if !ok || !a.loginAllowed(c.user) || a.loadState(c.user).ver != c.ver {
		sendJSON(w, map[string]interface{}{"error": msgStartAgain, "restart": true})
		return
	}
	if r.PostForm != nil {
		r.PostForm.Set("username", c.user)
	}
	addr := loginAddress(r)
	//One code at a time, from the check of the brake to the record of a failure: codes sent in
	//parallel would otherwise all pass the check before the first failure is counted
	a.two.gate.Lock()
	now := a.timeNow()
	if !a.limit.allow(c.user, addr, now) {
		a.two.gate.Unlock()
		utils.SendErrorResponse(w, TooManyLoginsMessage)
		return
	}
	codesAllowed := !a.codesLocked(c.user, now) || a.limit.isKnown(c.user, addr)
	recovery, good := a.useSecondFactor(c.user, code, codesAllowed)
	if !good {
		a.limit.failed(c.user, addr, true, now)
		a.codeFailed(c.user, now)
	}
	a.two.gate.Unlock()
	if !good {
		a.Audit(c.user, "login.2fa.failed", c.user, clientAddr(r), "")
		if a.Logger != nil {
			a.Logger.PrintAndLog("auth", logName(c.user)+" second sign-in step rejected", nil)
		}
		if a.OnLoginFailure != nil {
			a.OnLoginFailure(r, c.user)
		}
		if !codesAllowed {
			utils.SendErrorResponse(w, TooManyLoginsMessage)
			return
		}
		utils.SendErrorResponse(w, msgWrongCode)
		return
	}
	a.two.mu.Lock()
	_, stillThere := a.two.challenges[token]
	delete(a.two.challenges, token) //one session per password entry
	a.two.mu.Unlock()
	if !stillThere {
		sendJSON(w, map[string]interface{}{"error": msgStartAgain, "restart": true})
		return
	}
	a.limit.succeeded(c.user, addr)
	a.LoginUserByRequest(w, r, c.user, c.remember)
	detail := ""
	if recovery {
		detail = "recovery code"
		a.Audit(c.user, "2fa.recovery_used", c.user, clientAddr(r), "")
	}
	a.Audit(c.user, "login", c.user, clientAddr(r), detail)
	if a.Logger != nil {
		a.Logger.PrintAndLog("auth", logName(c.user)+" logged in.", nil)
	}
	utils.SendOK(w)
}

/* Managing the own account */

// TwoFactorStatus is what the account page shows
type TwoFactorStatus struct {
	Username     string
	Enabled      bool
	Since        int64
	RecoveryLeft int
}

func (a *AuthAgent) selfRequest(w http.ResponseWriter, r *http.Request, post bool) (string, bool) {
	if post && r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "405 - Method not allowed, use POST", http.StatusMethodNotAllowed)
		return "", false
	}
	username, ok := a.sessionUser(r)
	if !ok {
		http.Error(w, "401 - Unauthorized", http.StatusUnauthorized)
		return "", false
	}
	if post {
		r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)
	}
	return username, true
}

// HandleTwoFactorStatus GET: the state of the signed-in account
func (a *AuthAgent) HandleTwoFactorStatus(w http.ResponseWriter, r *http.Request) {
	username, ok := a.selfRequest(w, r, false)
	if !ok {
		return
	}
	st := TwoFactorStatus{Username: username, Enabled: a.TwoFactorEnabled(username)}
	if rec, err := a.readTwoFactor(username); err == nil {
		st.Since, st.RecoveryLeft = rec.Since, len(rec.Recovery)
	}
	sendJSON(w, st)
}

func (a *AuthAgent) confirmForTwoFactor(w http.ResponseWriter, r *http.Request, purpose string) bool {
	password, _ := utils.PostPara(r, "password")
	if len(password) > maxPasswordLength {
		password = password[:maxPasswordLength]
	}
	if err := a.confirmPasswordAt(r, password, purpose, a.timeNow()); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return false
	}
	return true
}

// accountLabel tells accounts of several servers apart in the authenticator app
func accountLabel(username string, r *http.Request) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		host, _ = os.Hostname()
	}
	host = strings.Map(func(c rune) rune {
		if c == ':' || c == '/' || c == '?' || c == '#' || c <= ' ' {
			return '-'
		}
		return c
	}, host)
	return username + "@" + host
}

// HandleTwoFactorBegin POST password: makes a new secret and its QR code. Nothing is switched on yet.
func (a *AuthAgent) HandleTwoFactorBegin(w http.ResponseWriter, r *http.Request) {
	username, ok := a.selfRequest(w, r, true)
	if !ok {
		return
	}
	if a.TwoFactorEnabled(username) {
		utils.SendErrorResponse(w, "Two-step sign-in is already on for this account.")
		return
	}
	if !a.confirmForTwoFactor(w, r, "2fa.setup") {
		return
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "Dunree", AccountName: accountLabel(username, r), Period: totpPeriod,
		Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1, SecretSize: 20})
	if err != nil {
		utils.SendErrorResponse(w, "Unable to create a new secret.")
		return
	}
	img, err := key.Image(240, 240) //drawn here: the secret never goes to another service
	var buf bytes.Buffer
	if err == nil {
		err = png.Encode(&buf, img)
	}
	if err != nil {
		utils.SendErrorResponse(w, "Unable to draw the QR code.")
		return
	}
	a.two.mu.Lock()
	if a.two.setups == nil {
		a.two.setups = map[string]pendingSetup{}
	}
	a.two.setups[username] = pendingSetup{secret: key.Secret(), expires: a.timeNow().Add(setupLifetime)}
	a.two.mu.Unlock()
	sendJSON(w, map[string]string{"secret": key.Secret(), "account": accountLabel(username, r),
		"qr": "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())})
}

// HandleTwoFactorEnable POST code: switches it on once the app shows a right code. Returns the recovery codes.
func (a *AuthAgent) HandleTwoFactorEnable(w http.ResponseWriter, r *http.Request) {
	username, ok := a.selfRequest(w, r, true)
	if !ok {
		return
	}
	code, _ := utils.PostPara(r, "code")
	addr := loginAddress(r)
	now := a.timeNow()
	if !a.limit.allow(username, addr, now) {
		utils.SendErrorResponse(w, TooManyLoginsMessage)
		return
	}
	remember := sessionRemember(a, r)

	a.two.mu.Lock()
	p, found := a.two.setups[username]
	if !found || now.After(p.expires) || a.TwoFactorEnabled(username) {
		a.two.mu.Unlock()
		utils.SendErrorResponse(w, "The setup expired. Start it again.")
		return
	}
	step, good := totpStep(p.secret, normaliseCode(code), now)
	if !good {
		a.two.mu.Unlock()
		a.limit.failed(username, addr, true, now)
		utils.SendErrorResponse(w, msgWrongCode)
		return
	}
	codes, salt, hashes := newRecoveryCodes()
	err := a.Database.Write("auth", twoFactorPrefix+username,
		twoFactorRecord{Secret: p.secret, LastStep: step, Salt: salt, Recovery: hashes, Since: now.Unix()})
	if err == nil {
		delete(a.two.setups, username)
	}
	a.two.mu.Unlock()
	if err != nil {
		utils.SendErrorResponse(w, "Unable to save: "+err.Error())
		return
	}
	//other sessions of the account end; this one is issued again
	a.bumpSession(username)
	a.LoginUserByRequest(w, r, username, remember)
	a.Audit(username, "2fa.enabled", username, clientAddr(r), "")
	sendJSON(w, map[string]interface{}{"recovery": codes})
}

// HandleTwoFactorDisable POST password
func (a *AuthAgent) HandleTwoFactorDisable(w http.ResponseWriter, r *http.Request) {
	username, ok := a.selfRequest(w, r, true)
	if !ok {
		return
	}
	if !a.TwoFactorEnabled(username) {
		utils.SendErrorResponse(w, errTwoFactorOff.Error())
		return
	}
	if !a.confirmForTwoFactor(w, r, "2fa.disable") {
		return
	}
	remember := sessionRemember(a, r)
	if err := a.removeTwoFactor(username); err != nil {
		utils.SendErrorResponse(w, "Unable to save: "+err.Error())
		return
	}
	a.bumpSession(username)
	a.LoginUserByRequest(w, r, username, remember)
	a.Audit(username, "2fa.disabled", username, clientAddr(r), "")
	utils.SendOK(w)
}

// HandleTwoFactorRecovery POST password: replaces the recovery codes
func (a *AuthAgent) HandleTwoFactorRecovery(w http.ResponseWriter, r *http.Request) {
	username, ok := a.selfRequest(w, r, true)
	if !ok {
		return
	}
	if !a.TwoFactorEnabled(username) {
		utils.SendErrorResponse(w, errTwoFactorOff.Error())
		return
	}
	if !a.confirmForTwoFactor(w, r, "2fa.recovery") {
		return
	}
	a.two.mu.Lock()
	rec, err := a.readTwoFactor(username)
	var codes []string
	if err == nil {
		codes, rec.Salt, rec.Recovery = newRecoveryCodes()
		err = a.Database.Write("auth", twoFactorPrefix+username, rec)
	}
	a.two.mu.Unlock()
	if err != nil {
		utils.SendErrorResponse(w, "Unable to save: "+err.Error())
		return
	}
	a.Audit(username, "2fa.recovery_new", username, clientAddr(r), "")
	sendJSON(w, map[string]interface{}{"recovery": codes})
}

func (a *AuthAgent) removeTwoFactor(username string) error {
	a.two.mu.Lock()
	defer a.two.mu.Unlock()
	delete(a.two.setups, username)
	delete(a.two.codeFails, username)
	if !a.TwoFactorEnabled(username) {
		return nil
	}
	return a.Database.Delete("auth", twoFactorPrefix+username)
}

// AdminsWithoutTwoFactor lists the enabled admin accounts that sign in with a password only, and how many there are
func (a *AuthAgent) AdminsWithoutTwoFactor() (missing []string, admins int) {
	for _, u := range a.ListUserInfo() {
		if u.Role != RoleAdmin || u.Disabled {
			continue
		}
		admins++
		if !u.TwoFactor {
			missing = append(missing, u.Username)
		}
	}
	return
}

// CheckPasswordOnlyAccess is for interfaces that can only ask for a user name and password (WebDAV with the
// admin accounts). It refuses disabled and read-only accounts and accounts with two-step sign-in, which a
// password alone must not open, and it counts wrong passwords on the login brake.
func (a *AuthAgent) CheckPasswordOnlyAccess(r *http.Request, username, password string) bool {
	if len(username) > maxUsernameLength || len(password) > maxPasswordLength {
		return false
	}
	addr := loginAddress(r)
	now := a.timeNow()
	if !a.limit.allow(username, addr, now) || (a.LoginGuard != nil && !a.LoginGuard(r)) {
		return false
	}
	if !a.ValidateUsernameAndPassword(username, password) {
		a.limit.failed(username, addr, a.UserExists(username), now)
		if a.OnLoginFailure != nil {
			a.OnLoginFailure(r, username)
		}
		return false
	}
	return a.loginAllowed(username) && a.GetRole(username) == RoleAdmin && !a.TwoFactorEnabled(username)
}
