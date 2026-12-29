package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/TheTractorHacker/dunree/mod/database"
)

type tfRig struct {
	t   *testing.T
	a   *AuthAgent
	now time.Time
}

func newTFRig(t *testing.T) *tfRig {
	t.Helper()
	fastPW(t)
	reauthMu.Lock()
	reauthByUser = map[string]*reauthState{}
	reauthMu.Unlock()
	r := &tfRig{t: t, a: newTestAgent(t), now: time.Unix(1_800_000_000, 0)}
	r.a.nowFn = func() time.Time { return r.now }
	if err := r.a.CreateUserAccount("root", "password-1", ""); err != nil {
		t.Fatal(err)
	}
	return r
}

func (rig *tfRig) do(h http.HandlerFunc, c *http.Cookie, form url.Values) (map[string]any, *http.Cookie, string) {
	rig.t.Helper()
	w := httptest.NewRecorder()
	h(w, reqWith(c, http.MethodPost, "/x", form))
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	var cookie *http.Cookie
	for _, k := range w.Result().Cookies() {
		if k.Name == rig.a.SessionName && k.Value != "" && k.MaxAge >= 0 {
			cookie = k
		}
	}
	return out, cookie, w.Body.String()
}

func (rig *tfRig) code(secret string) string {
	c, err := totp.GenerateCode(secret, rig.now)
	if err != nil {
		rig.t.Fatal(err)
	}
	return c
}

func (rig *tfRig) wrongCode(secret string) string {
	for _, c := range []string{"000000", "111111", "222222", "333333"} {
		if _, ok := totpStep(secret, c, rig.now); !ok {
			return c
		}
	}
	rig.t.Fatal("no wrong code")
	return ""
}

// enable switches two-step sign-in on for root and returns the session, secret and recovery codes
func (rig *tfRig) enable() (*http.Cookie, string, []string) {
	rig.t.Helper()
	c := login(rig.t, rig.a, "root", "password-1")
	if c == nil {
		rig.t.Fatal("no session")
	}
	begin, _, body := rig.do(rig.a.HandleTwoFactorBegin, c, url.Values{"password": {"password-1"}})
	secret, _ := begin["secret"].(string)
	if secret == "" || begin["qr"] == nil {
		rig.t.Fatal("begin: " + body)
	}
	if rig.a.TwoFactorEnabled("root") {
		rig.t.Fatal("on before a code was confirmed")
	}
	if _, _, body := rig.do(rig.a.HandleTwoFactorEnable, c, url.Values{"code": {rig.wrongCode(secret)}}); rig.a.TwoFactorEnabled("root") {
		rig.t.Fatal("enabled with a wrong code: " + body)
	}
	res, fresh, body := rig.do(rig.a.HandleTwoFactorEnable, c, url.Values{"code": {rig.code(secret)}})
	list, _ := res["recovery"].([]any)
	if len(list) != RecoveryCodeCount || fresh == nil {
		rig.t.Fatal("enable: " + body)
	}
	if rig.a.CheckAuth(reqWith(c, "GET", "/", nil)) {
		rig.t.Fatal("the old session survived switching two-step sign-in on")
	}
	var codes []string
	for _, v := range list {
		codes = append(codes, v.(string))
	}
	rig.now = rig.now.Add(time.Minute)
	return fresh, secret, codes
}

func (rig *tfRig) password() (challenge string) {
	rig.t.Helper()
	res, cookie, body := rig.do(rig.a.HandleLogin, nil, url.Values{"username": {"root"}, "password": {"password-1"}})
	if cookie != nil {
		rig.t.Fatal("the password step created a session")
	}
	challenge, _ = res["challenge"].(string)
	if res["twoFactor"] != true || challenge == "" {
		rig.t.Fatal("no challenge: " + body)
	}
	return
}

func (rig *tfRig) second(challenge, code string) (*http.Cookie, string) {
	_, c, body := rig.do(rig.a.HandleTwoFactorLogin, nil, url.Values{"challenge": {challenge}, "code": {code}, "username": {"somebody-else"}})
	return c, body
}

func TestTwoFactorSignIn(t *testing.T) {
	rig := newTFRig(t)
	_, secret, codes := rig.enable()

	ch := rig.password()
	if c, _ := rig.second(ch, rig.wrongCode(secret)); c != nil {
		t.Fatal("wrong code accepted")
	}
	code := rig.code(secret)
	c, body := rig.second(ch, code)
	if c == nil || !rig.a.CheckAuth(reqWith(c, "GET", "/", nil)) {
		t.Fatal("right code refused: " + body)
	}
	if again, _ := rig.second(ch, code); again != nil {
		t.Fatal("a challenge worked twice")
	}
	//replay of the same code with a new password entry
	if again, _ := rig.second(rig.password(), code); again != nil {
		t.Fatal("a code was accepted twice")
	}
	rig.now = rig.now.Add(31 * time.Second)
	if c, body := rig.second(rig.password(), " "+rig.code(secret)[:3]+" "+rig.code(secret)[3:]); c == nil {
		t.Fatal("code with a space refused: " + body)
	}
	//recovery code: once
	if c, body := rig.second(rig.password(), codes[0]); c == nil {
		t.Fatal("recovery code refused: " + body)
	}
	if c, _ := rig.second(rig.password(), codes[0]); c != nil {
		t.Fatal("recovery code worked twice")
	}
	if rec, _ := rig.a.readTwoFactor("root"); len(rec.Recovery) != RecoveryCodeCount-1 {
		t.Fatal("recovery code not used up")
	} else {
		for _, h := range rec.Recovery {
			if h == codes[1] || len(h) != 64 {
				t.Fatal("recovery codes are not stored hashed")
			}
		}
	}
}

func TestTwoFactorChallengeLimits(t *testing.T) {
	rig := newTFRig(t)
	_, secret, _ := rig.enable()

	ch := rig.password()
	rig.now = rig.now.Add(challengeLifetime + time.Second)
	if c, _ := rig.second(ch, rig.code(secret)); c != nil {
		t.Fatal("expired challenge accepted")
	}
	ch = rig.password()
	for i := 0; i < challengeMaxAttempts; i++ {
		rig.second(ch, rig.wrongCode(secret))
	}
	if c, _ := rig.second(ch, rig.code(secret)); c != nil {
		t.Fatal("more attempts than allowed on one challenge")
	}
	//a password change voids a pending challenge
	rig.now = rig.now.Add(time.Hour)
	rig.a.limit = loginLimiter{}
	ch = rig.password()
	rig.a.SetPassword("root", "password-2")
	if c, _ := rig.second(ch, rig.code(secret)); c != nil {
		t.Fatal("challenge survived a password change")
	}
}

func TestTwoFactorCountsOnTheLoginBrake(t *testing.T) {
	rig := newTFRig(t)
	_, secret, _ := rig.enable()
	//giving the right password again and again must not reset the brake
	rig.a.limit = loginLimiter{}
	wrong := 0
	for i := 0; i < 20 && wrong < loginIPFailures; i++ {
		ch := rig.password()
		for j := 0; j < 3 && wrong < loginIPFailures; j++ {
			rig.second(ch, rig.wrongCode(secret))
			wrong++
		}
	}
	res, cookie, body := rig.do(rig.a.HandleLogin, nil, url.Values{"username": {"root"}, "password": {"password-1"}})
	if cookie != nil || res["error"] != TooManyLoginsMessage {
		t.Fatal("no brake after wrong codes: " + body)
	}
}

// Codes sent all at once are counted like codes sent one after another
func TestTwoFactorParallelGuesses(t *testing.T) {
	rig := newTFRig(t)
	_, secret, _ := rig.enable()
	rig.a.limit = loginLimiter{}
	bad := rig.wrongCode(secret)
	var tokens []string
	for i := 0; i < 40; i++ {
		tokens = append(tokens, rig.password())
	}
	var wg sync.WaitGroup
	for _, ch := range tokens {
		wg.Add(1)
		go func(ch string) {
			defer wg.Done()
			rig.second(ch, bad)
		}(ch)
	}
	wg.Wait()
	rig.a.limit.mu.Lock()
	n := len(rig.a.limit.users["root"].failures)
	rig.a.limit.mu.Unlock()
	if n > loginIPFailures {
		t.Errorf("%d codes were checked, the brake allows %d", n, loginIPFailures)
	}
}

func TestTwoFactorCodeLockPerAccount(t *testing.T) {
	rig := newTFRig(t)
	_, secret, codes := rig.enable()
	for i := 0; i < codeFailures; i++ {
		rig.a.codeFailed("root", rig.now)
	}
	rig.a.limit = loginLimiter{} //a new address that never signed in
	if c, _ := rig.second(rig.password(), rig.code(secret)); c != nil {
		t.Fatal("codes must be refused for an unknown address after too many wrong ones")
	}
	if c, body := rig.second(rig.password(), codes[0]); c == nil {
		t.Fatal("a recovery code must still work: " + body)
	}
}

func TestTwoFactorDisableAndRegenerate(t *testing.T) {
	rig := newTFRig(t)
	c, _, codes := rig.enable()
	if _, _, body := rig.do(rig.a.HandleTwoFactorDisable, c, url.Values{"password": {"nope"}}); !rig.a.TwoFactorEnabled("root") {
		t.Fatal("disabled with a wrong password: " + body)
	}
	if _, _, body := rig.do(rig.a.HandleTwoFactorRecovery, c, url.Values{}); body == "" || rig.a.TwoFactorEnabled("root") == false {
		t.Fatal("regenerate without a password: " + body)
	}
	res, _, body := rig.do(rig.a.HandleTwoFactorRecovery, c, url.Values{"password": {"password-1"}})
	if list, _ := res["recovery"].([]any); len(list) != RecoveryCodeCount {
		t.Fatal("regenerate: " + body)
	}
	if c2, _ := rig.second(rig.password(), codes[0]); c2 != nil {
		t.Fatal("an old recovery code still works")
	}
	//GET must not change anything
	w := httptest.NewRecorder()
	rig.a.HandleTwoFactorDisable(w, reqWith(c, http.MethodGet, "/x", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatal("GET accepted")
	}
	res, fresh, body := rig.do(rig.a.HandleTwoFactorDisable, c, url.Values{"password": {"password-1"}})
	if rig.a.TwoFactorEnabled("root") || fresh == nil {
		t.Fatal("disable: " + body)
	}
	if rig.a.CheckAuth(reqWith(c, "GET", "/", nil)) {
		t.Fatal("old session survived switching it off")
	}
	if login(t, rig.a, "root", "password-1") == nil {
		t.Fatal("password sign-in must work again")
	}
}

func TestTwoFactorFollowsTheAccount(t *testing.T) {
	rig := newTFRig(t)
	rig.enable()
	if err := rig.a.RenameUser("root", "boss"); err != nil {
		t.Fatal(err)
	}
	if !rig.a.TwoFactorEnabled("boss") || rig.a.TwoFactorEnabled("root") {
		t.Fatal("rename dropped two-step sign-in")
	}
	rig.a.CreateUserAccount("other", "password-9", "")
	if err := rig.a.DeleteUser("boss"); err != nil {
		t.Fatal(err)
	}
	if rig.a.TwoFactorEnabled("boss") {
		t.Fatal("record left behind after delete")
	}
	rig.a.CreateUserAccount("boss", "password-3", "")
	if rig.a.TwoFactorEnabled("boss") {
		t.Fatal("a new account inherited a record")
	}
}

func TestTwoFactorAdminReset(t *testing.T) {
	rig := newTFRig(t)
	rig.enable()
	rig.a.CreateUserAccount("second", "password-2", "")
	c := login(t, rig.a, "second", "password-2")
	act := func(form url.Values) string {
		_, _, body := rig.do(rig.a.HandleUserAction, c, form)
		return body
	}
	body := act(url.Values{"action": {"reset2fa"}, "username": {"root"}, "myPassword": {"wrong"}})
	if !rig.a.TwoFactorEnabled("root") {
		t.Fatal("reset with a wrong password: " + body)
	}
	body = act(url.Values{"action": {"reset2fa"}, "username": {"root"}, "myPassword": {"password-2"}})
	if rig.a.TwoFactorEnabled("root") {
		t.Fatal("reset: " + body)
	}
	//an account with two-step sign-in cannot replace its own password without the current one
	root, _, _ := rig.enable()
	c = root
	act(url.Values{"action": {"setPassword"}, "username": {"root"}, "password": {"password-new"}})
	if ok, _ := rig.a.ValidateUsernameAndPasswordWithReason("root", "password-new"); ok {
		t.Fatal("own password replaced without the current one")
	}
}

func TestPasswordOnlyAccess(t *testing.T) {
	rig := newTFRig(t)
	req := reqWith(nil, "PROPFIND", "/", nil)
	if !rig.a.CheckPasswordOnlyAccess(req, "root", "password-1") {
		t.Fatal("admin without two-step sign-in must keep WebDAV access")
	}
	rig.a.CreateUser("view", "password-v", RoleViewer)
	if rig.a.CheckPasswordOnlyAccess(req, "view", "password-v") {
		t.Fatal("a viewer may not write files")
	}
	rig.enable()
	if rig.a.CheckPasswordOnlyAccess(req, "root", "password-1") {
		t.Fatal("password alone opened an account with two-step sign-in")
	}
}

func TestResetTwoFactorOffline(t *testing.T) {
	fastPW(t)
	path := filepath.Join(t.TempDir(), "sys.db")
	db, err := database.NewDatabase(path, database.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	db.NewTable("auth")
	db.Write("auth", "passhash/root", HashPassword("password-1"))
	db.Write("auth", twoFactorPrefix+"root", twoFactorRecord{Secret: "JBSWY3DPEHPK3PXP"})
	db.Close()
	auto := "auto"
	if err := ResetTwoFactor(&auto, &path, "nobody"); err == nil {
		t.Fatal("unknown account accepted")
	}
	if err := ResetTwoFactor(&auto, &path, "root"); err != nil {
		t.Fatal(err)
	}
	if err := ResetTwoFactor(&auto, &path, "root"); err == nil {
		t.Fatal("second reset must say there is nothing to do")
	}
	db, err = database.NewDatabase(path, database.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var ver int
	db.Read("auth", "sessver/root", &ver)
	if db.KeyExists("auth", twoFactorPrefix+"root") || !db.KeyExists("auth", "passhash/root") || ver != 1 {
		t.Fatal("the reset must remove only the two-step record and end sessions")
	}
}
