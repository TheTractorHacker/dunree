package main

/*
	webuihttps_api.go

	HTTPS for the admin interface as a setting (mod/webuitls/setting.go): which mode is in effect and why,
	and the guided switch on System > Utilities > Security. A change is stored and takes effect by a restart.

	  GET  /api/webui/https        what is in effect, the new address and what may need to change
	  POST /api/webui/https/set    mode=auto|off, password
*/

import (
	"encoding/json"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/TheTractorHacker/dunree/mod/baseline"
	"github.com/TheTractorHacker/dunree/mod/cluster"
	"github.com/TheTractorHacker/dunree/mod/utils"
	"github.com/TheTractorHacker/dunree/mod/webuitls"
)

var (
	webUITLSSource = webuitls.SourceDefault //why *webUITLSMode has its value
	webUITLSSwitch sync.Mutex
	//restartForHTTPS restarts the program after the answer was sent (replaced in tests)
	restartForHTTPS = func() error {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		go func() {
			SystemWideLogger.Println("The HTTPS setting of the admin interface changed. Restarting in 2 seconds...")
			time.Sleep(2 * time.Second)
			ShutdownSeq()
			restartSelf(exe)
		}()
		return nil
	}
)

// resolveWebUITLS sets *webUITLSMode from the flag, the stored choice or the kind of installation.
// Called once at start, before anything reads the mode.
func resolveWebUITLS() {
	explicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "webui_tls" {
			explicit = true
		}
	})
	fresh, _ := baseline.IsFresh(baselineProbe)
	mode, source, err := webuitls.Resolve(CONF_FOLDER, explicit, *webUITLSMode, fresh)
	if err != nil {
		log.Printf("[webui] problem with %s, using webui_tls=%s: %v", filepath.Join(CONF_FOLDER, webuitls.SettingFileName), mode, err)
	}
	*webUITLSMode, webUITLSSource = mode, source
}

type webUIHTTPSView struct {
	Mode     string //off, auto or custom: what runs now
	Source   string //flag, setting or default
	Port     string //the port of the admin interface
	Loopback bool   //it only answers on this machine
	//things that point at the admin address and need the new one
	RulesToAdmin []string
	ClusterRole  string
	FleetPort    bool
	Windows      bool
	Docker       bool
}

// HandleWebUIHTTPS GET
func HandleWebUIHTTPS(w http.ResponseWriter, r *http.Request) {
	v := webUIHTTPSView{Mode: *webUITLSMode, Source: webUITLSSource, Port: portOf(*webUIPort), FleetPort: *fleetPort != "",
		Windows: runtime.GOOS == "windows", Docker: *runningInDocker, RulesToAdmin: []string{}}
	if host, _, err := net.SplitHostPort(*webUIPort); err == nil && host != "" {
		ip := net.ParseIP(host)
		v.Loopback = host == "localhost" || (ip != nil && ip.IsLoopback())
	}
	section("rules to the admin interface", func() {
		if f := collectPostureFactsDNS(false); f.Proxy != nil {
			for _, rule := range f.Proxy.Rules {
				if rule.TargetsAdmin {
					v.RulesToAdmin = append(v.RulesToAdmin, rule.Name)
				}
			}
		}
	})
	if clusterMgr != nil {
		if role := clusterMgr.Role(); role != cluster.RoleStandalone {
			v.ClusterRole = role
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	js, _ := json.Marshal(v)
	utils.SendJSONResponse(w, string(js))
}

// switchWebUIHTTPS checks and stores a new choice. It does not restart.
func switchWebUIHTTPS(mode string) error {
	if webUITLSSource == webuitls.SourceFlag {
		return errors.New("HTTPS is set by the -webui_tls start parameter. Change it where Dunree is started")
	}
	if mode != webuitls.ModeAuto && mode != webuitls.ModeOff {
		return errors.New("the mode must be auto or off")
	}
	if mode == *webUITLSMode {
		return errors.New("that is already the case")
	}
	if mode == webuitls.ModeAuto {
		//make the certificate now: if that fails, the running page must not be replaced by one that cannot start
		if _, err := webuitls.EnsureCertOpts(filepath.Join(CONF_FOLDER, "webui"), mode, webUICertOptions()); err != nil {
			return errors.New("unable to prepare the certificate: " + err.Error())
		}
	}
	return webuitls.SaveSetting(CONF_FOLDER, mode)
}

// HandleWebUIHTTPSSet POST mode, password
func HandleWebUIHTTPSSet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "405 - Method not allowed, use POST", http.StatusMethodNotAllowed)
		return
	}
	mode, err := utils.PostPara(r, "mode")
	if err != nil {
		utils.SendErrorResponse(w, "mode is missing")
		return
	}
	if requireAuth {
		password, _ := utils.PostPara(r, "password")
		if err := authAgent.ConfirmPassword(r, password, "webui.https"); err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
	}
	webUITLSSwitch.Lock()
	defer webUITLSSwitch.Unlock()
	if err := switchWebUIHTTPS(mode); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	if mode == webuitls.ModeOff {
		//A browser does not let a plain HTTP page replace a cookie marked Secure: remove them now, or
		//signing in over http fails
		if requireAuth {
			authAgent.Logout(w, r)
		}
		for _, name := range []string{CSRF_COOKIENAME, LEGACY_CSRF_COOKIENAME} {
			http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, Secure: r.TLS != nil, HttpOnly: true})
		}
	}
	if err := restartForHTTPS(); err != nil {
		utils.SendErrorResponse(w, "Saved. Restart Dunree yourself for it to take effect: "+err.Error())
		return
	}
	utils.SendOK(w)
}
