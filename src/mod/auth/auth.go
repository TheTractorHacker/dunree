package auth

/*

	author: tobychui
*/

import (
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"encoding/hex"

	db "github.com/TheTractorHacker/dunree/mod/database"
	"github.com/TheTractorHacker/dunree/mod/info/logger"
	"github.com/TheTractorHacker/dunree/mod/utils"
	"github.com/gorilla/securecookie"
	"github.com/gorilla/sessions"
)

type AuthAgent struct {
	//Session related
	SessionName             string
	LegacySessionNames      []string //cookie names an earlier build used for the session, still accepted (legacy_session.go)
	SessionStore            *sessions.CookieStore
	Database                *db.Database
	LoginRedirectionHandler func(http.ResponseWriter, *http.Request)
	Logger                  *logger.Logger

	LoginGuard     func(r *http.Request) bool             //Optional: return false to refuse login attempts (e.g. auto-banned client)
	OnLoginFailure func(r *http.Request, username string) //Optional: called after a failed login attempt

	cache userCache //account state cache (role / disabled / session generation), see users.go
	audit auditLog  //admin account audit log, see users.go

	limit   loginLimiter //brake on password guessing, see loginlimit.go
	revoked revocations  //signed out sessions, see logout.go

	legacyCodecs []securecookie.Codec //30 day (securecookie default) check for sessions without "exp", see sessionUser

	sessConf sessionConf      //session lifetime settings, see session_settings.go
	nowFn    func() time.Time //test hook, nil = time.Now

	two twoFactorState //two-step sign-in, see twofactor.go
}

type AuthEndpoints struct {
	Login         string
	Logout        string
	Register      string
	CheckLoggedIn string
	Autologin     string
}

// Constructor
func NewAuthenticationAgent(sessionName string, key []byte, sysdb *db.Database, allowReg bool, systemLogger *logger.Logger, loginRedirectionHandler func(http.ResponseWriter, *http.Request)) *AuthAgent {
	store := sessions.NewCookieStore(key)
	store.Options.HttpOnly = true
	store.Options.SameSite = http.SameSiteLaxMode
	//securecookie rejects cookies older than its own MaxAge (30 days by default): raise it so the
	//configured "remember me" lifetime (up to a year) is honoured; the real lifetime is checked via "exp"
	store.MaxAge(sessionStoreMaxAge)
	err := sysdb.NewTable("auth")
	if err != nil {
		systemLogger.Println("Failed to create auth database. Terminating.")
		panic(err)
	}
	sysdb.NewTable("settings")

	//Create a new AuthAgent object
	newAuthAgent := AuthAgent{
		SessionName:             sessionName,
		SessionStore:            store,
		legacyCodecs:            securecookie.CodecsFromPairs(key),
		Database:                sysdb,
		LoginRedirectionHandler: loginRedirectionHandler,
		Logger:                  systemLogger,
	}

	newAuthAgent.loadSessionSettings()

	//Return the authAgent
	return &newAuthAgent
}

func GetSessionKey(sysdb *db.Database, logger *logger.Logger) (string, error) {
	sysdb.NewTable("auth")
	sessionKey := ""
	if !sysdb.KeyExists("auth", "sessionkey") {
		key := make([]byte, 32)
		rand.Read(key)
		sessionKey = string(key)
		sysdb.Write("auth", "sessionkey", sessionKey)
		logger.PrintAndLog("auth", "New authentication session key generated", nil)
	} else {
		logger.PrintAndLog("auth", "Authentication session key loaded from database", nil)
		err := sysdb.Read("auth", "sessionkey", &sessionKey)
		if err != nil {
			return "", errors.New("database read error. Is the database file corrupted?")
		}
	}
	return sessionKey, nil
}

// This function will handle an http request and redirect to the given login address if not logged in
func (a *AuthAgent) HandleCheckAuth(w http.ResponseWriter, r *http.Request, handler func(http.ResponseWriter, *http.Request)) {
	if a.CheckAuth(r) {
		//User already logged in
		handler(w, r)
	} else {
		//User not logged in
		a.LoginRedirectionHandler(w, r)
	}
}

// Handle login request, require POST username and password
func (a *AuthAgent) HandleLogin(w http.ResponseWriter, r *http.Request) {

	if a.LoginGuard != nil && !a.LoginGuard(r) {
		http.Error(w, "429 - Too many failed attempts", http.StatusTooManyRequests)
		return
	}

	//A login is a few short fields: nothing larger is read
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)

	//Get username from request using POST mode
	username, err := utils.PostPara(r, "username")
	if err != nil {
		//Username not defined
		utils.SendErrorResponse(w, "Username not defined or empty.")
		return
	}

	//Get password from request using POST mode
	password, err := utils.PostPara(r, "password")
	if err != nil {
		//Password not defined
		utils.SendErrorResponse(w, "Password not defined or empty.")
		return
	}

	//Get rememberme settings
	rememberme := false
	rmbme, _ := utils.PostPara(r, "rmbme")
	if rmbme == "true" {
		rememberme = true
	}

	//Over-long names are refused without writing them anywhere. An account an older version allowed still works
	if len(username) > maxUsernameLength && !a.UserExists(username) {
		a.limit.failed("", loginAddress(r), false, a.timeNow())
		utils.SendErrorResponse(w, "Invalid username or password")
		return
	}
	if len(password) > maxPasswordLength {
		utils.SendErrorResponse(w, "Invalid username or password")
		return
	}

	addr := loginAddress(r)
	if !a.limit.allow(username, addr, a.timeNow()) {
		utils.SendErrorResponse(w, TooManyLoginsMessage)
		return
	}

	//Check the database and see if this user is in the database
	passwordCorrect, rejectionReason := a.ValidateUsernameAndPasswordWithReason(username, password)
	//The database contain this user information. Check its password if it is correct
	if passwordCorrect && !a.loginAllowed(username) {
		passwordCorrect, rejectionReason = false, "This account is disabled"
	}
	if passwordCorrect && a.TwoFactorEnabled(username) {
		//The password alone creates no session and does not reset the login brake, see twofactor.go
		sendJSON(w, map[string]interface{}{"twoFactor": true, "challenge": a.newChallenge(username, rememberme)})
		return
	}
	if passwordCorrect {
		//Password correct
		a.limit.succeeded(username, addr)
		// Set user as authenticated
		a.LoginUserByRequest(w, r, username, rememberme)
		a.Audit(username, "login", username, clientAddr(r), "")

		//Print the login message to console
		a.Logger.PrintAndLog("auth", logName(username)+" logged in.", nil)
		utils.SendOK(w)
	} else {
		//Password incorrect
		if a.limit.failed(username, addr, a.UserExists(username), a.timeNow()) {
			a.Logger.PrintAndLog("auth", "Too many wrong passwords from "+addr+", further attempts from there are refused for a while", nil)
		}
		a.Logger.PrintAndLog("auth", logName(username)+" login request rejected: "+rejectionReason, nil)
		a.Audit(username, "login.failed", username, clientAddr(r), "")
		if a.OnLoginFailure != nil {
			a.OnLoginFailure(r, username)
		}

		utils.SendErrorResponse(w, rejectionReason)
		return
	}
}

func (a *AuthAgent) ValidateUsernameAndPassword(username string, password string) bool {
	succ, _ := a.ValidateUsernameAndPasswordWithReason(username, password)
	return succ
}

// validate the username and password, return reasons if the auth failed
func (a *AuthAgent) ValidateUsernameAndPasswordWithReason(username string, password string) (bool, string) {
	var passwordInDB string
	err := a.Database.Read("auth", "passhash/"+username, &passwordInDB)
	if err != nil || passwordInDB == "" {
		//User not found or db exception. Spend the same time as for a wrong password, so the answer
		//does not tell which names exist
		VerifyPassword(password, dummyHash(), ProfileAdmin)
		return false, "Invalid username or password"
	}

	ok, needsRehash := VerifyPassword(password, passwordInDB, ProfileAdmin)
	if !ok {
		return false, "Invalid username or password"
	}

	if needsRehash {
		//Transparent migration from legacy unsalted SHA-512 (or weaker
		//argon2 parameters). Failure to upgrade must never fail the login
		if err := a.Database.Write("auth", "passhash/"+username, HashPassword(password)); err != nil {
			a.Logger.PrintAndLog("auth", "Unable to upgrade password hash of "+username, err)
		} else {
			a.Logger.PrintAndLog("auth", "Password hash of "+username+" upgraded to argon2id", nil)
		}
	}
	return true, ""
}

// Login the user by creating a valid session for this user
func (a *AuthAgent) LoginUserByRequest(w http.ResponseWriter, r *http.Request, username string, rememberme bool) {
	session, _ := a.SessionStore.Get(r, a.SessionName)

	session.Values["authenticated"] = true
	session.Values["username"] = username
	session.Values["rememberMe"] = rememberme
	session.Values["sessver"] = a.loadState(username).ver
	session.Values["sid"] = newSessionID()

	//Lifetime comes from the session settings (default: 1 hour, 7 days with remember me)
	session.Options = newSessionOptions(r, a.stampSession(session.Values, rememberme))
	session.Save(r, w)
}

func newSessionOptions(r *http.Request, maxAge int) *sessions.Options {
	return &sessions.Options{
		MaxAge:   maxAge,
		Path:     "/",
		HttpOnly: true,
		Secure:   RequestIsHTTPS(r),
		SameSite: http.SameSiteLaxMode,
	}
}

// Handle logout, reply OK after logged out. WILL NOT DO REDIRECTION
func (a *AuthAgent) HandleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { //POST only, so the CSRF check applies: another site cannot sign somebody out
		w.Header().Set("Allow", "POST")
		http.Error(w, "405 - Method not allowed, use POST", http.StatusMethodNotAllowed)
		return
	}
	username, err := a.GetUserName(w, r)
	if err != nil {
		utils.SendErrorResponse(w, "user not logged in")
		return
	}
	if username != "" {
		a.Logger.PrintAndLog("auth", logName(username)+" logged out", nil)
	}
	//The cookie stops working on the server too, not only in this browser
	a.revokeSession(r, username)
	// Revoke users authentication
	err = a.Logout(w, r)
	if err != nil {
		utils.SendErrorResponse(w, "Logout failed")
		return
	}

	utils.SendOK(w)
}

func (a *AuthAgent) Logout(w http.ResponseWriter, r *http.Request) error {
	session, err := a.SessionStore.Get(r, a.SessionName)
	if err != nil {
		return err
	}
	session.Values["authenticated"] = false
	session.Values["username"] = nil
	session.Options.MaxAge = -1
	a.expireLegacySessions(w, r) //a cookie under an old name must not log the browser back in
	return session.Save(r, w)
}

// Get the current session username from request
func (a *AuthAgent) GetUserName(w http.ResponseWriter, r *http.Request) (string, error) {
	if name, ok := a.sessionUser(r); ok {
		//This user has logged in.
		return name, nil
	} else {
		//This user has not logged in.
		return "", errors.New("user not logged in")
	}
}

// Get the current session user email from request
func (a *AuthAgent) GetUserEmail(w http.ResponseWriter, r *http.Request) (string, error) {
	if username, ok := a.sessionUser(r); ok {
		//This user has logged in.
		userEmail := ""
		err := a.Database.Read("auth", "email/"+username, &userEmail)
		if err != nil {
			return "", err
		}

		return userEmail, nil
	} else {
		//This user has not logged in.
		return "", errors.New("user not logged in")
	}
}

// Check if the user has logged in, return true / false in JSON
func (a *AuthAgent) CheckLogin(w http.ResponseWriter, r *http.Request) {
	if a.CheckAuth(r) {
		utils.SendJSONResponse(w, "true")
	} else {
		utils.SendJSONResponse(w, "false")
	}
}

// Handle new user register. Require POST username, password, group.
func (a *AuthAgent) HandleRegister(w http.ResponseWriter, r *http.Request, callback func(string, string)) {
	//Get username from request
	newusername, err := utils.PostPara(r, "username")
	if err != nil {
		utils.SendErrorResponse(w, "Missing 'username' paramter")
		return
	}

	//Get password from request
	password, err := utils.PostPara(r, "password")
	if err != nil {
		utils.SendErrorResponse(w, "Missing 'password' paramter")
		return
	}

	//Get email from request
	email, err := utils.PostPara(r, "email")
	if err != nil {
		utils.SendErrorResponse(w, "Missing 'email' paramter")
		return
	}

	_, err = mail.ParseAddress(email)
	if err != nil {
		utils.SendErrorResponse(w, "Invalid or malformed email")
		return
	}

	//Ok to proceed create this user
	err = a.CreateUserAccount(newusername, password, email)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	//Do callback if exists
	if callback != nil {
		callback(newusername, email)
	}

	//Return to the client with OK
	utils.SendOK(w)
	a.Logger.PrintAndLog("auth", "New user "+newusername+" added to system.", nil)
}

// Handle new user register without confirmation email. Require POST username, password, group.
func (a *AuthAgent) HandleRegisterWithoutEmail(w http.ResponseWriter, r *http.Request, callback func(string, string)) {
	//Get username from request
	newusername, err := utils.PostPara(r, "username")
	if err != nil {
		utils.SendErrorResponse(w, "Missing 'username' paramter")
		return
	}

	//Get password from request
	password, err := utils.PostPara(r, "password")
	if err != nil {
		utils.SendErrorResponse(w, "Missing 'password' paramter")
		return
	}

	//Ok to proceed create this user
	err = a.CreateUserAccount(newusername, password, "")
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	//Do callback if exists
	if callback != nil {
		callback(newusername, "")
	}

	//Return to the client with OK
	utils.SendOK(w)
	a.Logger.PrintAndLog("auth", "Admin account created: "+newusername, nil)
}

// Check authentication from request header's session value
func (a *AuthAgent) CheckAuth(r *http.Request) bool {
	_, ok := a.sessionUser(r)
	return ok
}

// Handle de-register of users. Require POST username.
// THIS FUNCTION WILL NOT CHECK FOR PERMISSION. PLEASE USE WITH PERMISSION HANDLER
func (a *AuthAgent) HandleUnregister(w http.ResponseWriter, r *http.Request) {
	//Check if the user is logged in
	if !a.CheckAuth(r) {
		//This user has not logged in
		utils.SendErrorResponse(w, "Login required to remove user from the system.")
		return
	}

	//Get username from request
	username, err := utils.PostPara(r, "username")
	if err != nil {
		utils.SendErrorResponse(w, "Missing 'username' paramter")
		return
	}

	err = a.UnregisterUser(username)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	//Return to the client with OK
	utils.SendOK(w)
	a.Logger.PrintAndLog("auth", "User "+username+" has been removed from the system", nil)
}

func (a *AuthAgent) UnregisterUser(username string) error {
	//Check if the user exists in the system database.
	if !a.Database.KeyExists("auth", "passhash/"+username) {
		//This user do not exists.
		return errors.New("this user does not exists")
	}

	//OK! Remove the user from the database
	a.Database.Delete("auth", "passhash/"+username)
	a.Database.Delete("auth", "email/"+username)
	a.removeTwoFactor(username)
	a.invalidate(username)
	return nil
}

// Get the number of users in the system
func (a *AuthAgent) GetUserCounts() int {
	entries, _ := a.Database.ListTable("auth")
	usercount := 0
	for _, keypairs := range entries {
		if strings.Contains(string(keypairs[0]), "passhash/") {
			//This is a user registry
			usercount++
		}
	}

	if usercount == 0 {
		a.Logger.PrintAndLog("auth", "There are no user in the database", nil)
	}
	return usercount
}

// List all username within the system
func (a *AuthAgent) ListUsers() []string {
	entries, _ := a.Database.ListTable("auth")
	results := []string{}
	for _, keypairs := range entries {
		if strings.Contains(string(keypairs[0]), "passhash/") {
			username := strings.Split(string(keypairs[0]), "/")[1]
			results = append(results, username)
		}
	}
	return results
}

// Check if the given username exists
func (a *AuthAgent) UserExists(username string) bool {
	userpasswordhash := ""
	err := a.Database.Read("auth", "passhash/"+username, &userpasswordhash)
	if err != nil || userpasswordhash == "" {
		return false
	}
	return true
}

// Update the session expire time given the request header.
func (a *AuthAgent) UpdateSessionExpireTime(w http.ResponseWriter, r *http.Request) bool {
	session, _ := a.SessionStore.Get(r, a.SessionName)
	if session.Values["authenticated"].(bool) {
		//User authenticated. Extend its expire time
		rememberme := session.Values["rememberMe"].(bool)
		//Extend the session expire time
		if rememberme {
			session.Options = newSessionOptions(r, 3600*24*7) //One week
		} else {
			session.Options = newSessionOptions(r, 3600*1) //One hour
		}
		session.Save(r, w)
		return true
	} else {
		return false
	}
}

// Create user account
func (a *AuthAgent) CreateUserAccount(newusername string, password string, email string) error {
	//Check user already exists
	if a.UserExists(newusername) {
		return errors.New("user with same name already exists")
	}

	defer a.invalidate(newusername)
	a.removeTwoFactor(newusername) //a new account never inherits an old record
	key := newusername
	hashedPassword := HashPassword(password)
	err := a.Database.Write("auth", "passhash/"+key, hashedPassword)
	if err != nil {
		return err
	}

	if email != "" {
		err = a.Database.Write("auth", "email/"+key, email)
		if err != nil {
			return err
		}
	}

	return nil
}

// Hash the given raw string into an unsalted sha512 hex digest.
// Deprecated for passwords: this is only kept to verify legacy stored hashes
// (see VerifyPassword). Use HashPassword for anything new.
func Hash(raw string) string {
	h := sha512.New()
	h.Write([]byte(raw))
	return hex.EncodeToString(h.Sum(nil))
}
