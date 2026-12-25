package main

/*
  ______
 |___  /
    / / ___  _ __ __ ___  ___   _
   / / / _ \| '__/ _` \ \/ / | | |
  / /_| (_) | | | (_| |>  <| |_| |
 /_____\___/|_|  \__,_/_/\_\\__, |
                             __/ |
                            |___/

Dunree - A general purpose HTTP reverse proxy and forwarding tool
Author: tobychui
License: AGPLv3

--------------------------------------------

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as published by
the Free Software Foundation, version 3 of the License or any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

*/

import (
	"flag"
	"fmt"
	"github.com/TheTractorHacker/dunree/mod/baseline"
	"github.com/TheTractorHacker/dunree/mod/offline"
	"github.com/TheTractorHacker/dunree/mod/posture"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/TheTractorHacker/dunree/mod/auth"
	"github.com/TheTractorHacker/dunree/mod/cluster"
	"github.com/TheTractorHacker/dunree/mod/geodb"
	"github.com/TheTractorHacker/dunree/mod/instance"
	"github.com/TheTractorHacker/dunree/mod/update"
	"github.com/TheTractorHacker/dunree/mod/updater"
	"github.com/TheTractorHacker/dunree/mod/utils"
	"github.com/TheTractorHacker/dunree/mod/webuitls"
	"github.com/google/uuid"
)

/* SIGTERM handler, do shutdown sequences before closing */
func SetupCloseHandler() {
	c := stopRequests //service.go: also receives the stop request of the Windows service manager
	//service.go: not under the Windows service manager (a user logoff would stop the service)
	notifyStopSignals(c, signal.Notify)
	go stopOnSignals(c, func() {
		instance.NotifyStopping() //so systemd shows a slow stop as stopping, not as a hang
		if clusterMgr != nil {
			clusterMgr.MarkHealthy() //a deliberate stop is not a failed start
		}
	}, ShutdownSeq, func(code int) { exitProcess(code) }, shutdownLog)
}

func main() {
	//"dunree service ..." and a start by the Windows service manager (service.go). Does nothing otherwise
	if serviceEntry() {
		return
	}
	//Parse startup flags
	flag.Parse()
	if *doctorMode {
		os.Exit(runDoctor()) //read-only report, see doctor.go. Never opens the database or binds a port
	}
	instance.NotifyStatus("Starting") //no-op unless started by systemd with Type=notify
	offline.Set(*offlineMode)         //-offline: no start-up / background outbound calls (mod/offline)

	//Initialize path variables from flags
	TMP_FOLDER = *path_tmp
	CONF_FOLDER = *path_conf
	CONF_HTTP_PROXY = CONF_FOLDER + "/proxy"
	CONF_STREAM_PROXY = CONF_FOLDER + "/streamproxy"
	CONF_CERT_STORE = CONF_FOLDER + "/certs"
	CONF_REDIRECTION = CONF_FOLDER + "/redirect"
	CONF_ACCESS_RULE = CONF_FOLDER + "/access"
	CONF_PATH_RULE = CONF_FOLDER + "/rules/pathrules"
	CONF_PLUGIN_GROUPS = CONF_FOLDER + "/plugin_groups.json"
	CONF_GEODB_PATH = CONF_FOLDER + "/geodb"
	CONF_LOG_CONFIG = CONF_FOLDER + "/log_conf.json"
	ACME_AUTORENEW_CONFIG_PATH = CONF_FOLDER + "/acme_conf.json"
	CONF_TRUSTED_PROXIES = CONF_FOLDER + "/trusted_proxies.json"
	CONF_WAF_CENTRAL = CONF_FOLDER + "/waf_central.json"

	//Enterprise baseline: look at what exists before this start creates anything (read only), see baselineapi.go
	baselineProbe = baseline.CaptureProbe(*path_database, CONF_FOLDER)

	//Warn about a leftover ./conf (etc.) when a custom folder is used: older builds ran
	//the config migrations against ./conf regardless of -conf
	for _, sp := range update.FindStrayDefaultPaths(map[string][2]string{
		"conf":    {"./conf", *path_conf},
		"tmp":     {"./tmp", *path_tmp},
		"log":     {"./log", *path_logFile},
		"plugin":  {"./plugins", *path_plugin},
		"webroot": {"./www", *path_webserver},
	}) {
		log.Printf("WARNING: %s exists but -%s=%s is in use, so %s is ignored. If an older build created it, check it for data you still need and remove it.", sp.Default, sp.Flag, sp.Used, sp.Default)
	}

	/* Out-of-process rollback watchdog (spawned by the in-app updater) */
	if *updaterWatchdog != "" {
		os.Exit(updater.RunWatchdog(*updaterWatchdog, log.Printf))
	}

	/* In-app updater. Creating the manager performs no I/O and no network access. */
	updateManager = updater.New(updater.Config{
		Repo:           *updateRepo,
		ConfDir:        CONF_FOLDER,
		DBPath:         *path_database,
		UUIDPath:       *path_uuid,
		CurrentVersion: PRODUCT_VERSION, //compared with Dunree releases; never COMPAT_VERSION
		InDocker:       *runningInDocker,
		Migrate: func() error {
			update.RunConfigUpdateInDir(CONF_FOLDER, 0, configVersionInt())
			return nil
		},
		Shutdown: func() {
			if SystemWideLogger != nil && sysdb != nil { //nothing to flush before startup completed
				ShutdownSeqForUpdater()
			}
		},
		Logf: func(format string, a ...any) {
			if SystemWideLogger != nil {
				SystemWideLogger.Println(fmt.Sprintf(format, a...))
			} else {
				log.Printf(format, a...)
			}
		},
	})
	/* Maintaince Function Modes */
	if *showver {
		fmt.Println(versionLine())
		os.Exit(0)
	}
	if *clusterGenSecret {
		s, err := cluster.GenerateSecret()
		if err != nil {
			fmt.Println("Unable to generate secret:", err)
			os.Exit(1)
		}
		fmt.Println(s)
		os.Exit(0)
	}
	if *geoDbUpdate {
		geodb.DownloadGeoDBUpdate(CONF_GEODB_PATH)
		os.Exit(0)
	}
	if *compactDatabase {
		os.Exit(runCompactDatabase(*path_database, *databaseBackend, os.Stdout, os.Stderr))
	}
	if *reset2FA != "" {
		if err := auth.ResetTwoFactor(databaseBackend, path_database, *reset2FA); err != nil {
			fmt.Fprintln(os.Stderr, "Dunree: "+err.Error())
			os.Exit(1)
		}
		fmt.Println("Two-step sign-in is now off for " + *reset2FA + ". Start Dunree, sign in with the password, and switch it on again.")
		os.Exit(0)
	}
	if *reset_account {
		//Reset admin account by removing all users from the system
		auth.ResetAccount(databaseBackend, path_database)
		os.Exit(0)
	}

	/* Main Dunree Routines */
	//If this start follows an in-app update, arm the automatic rollback timer.
	//Only touches local files; MarkHealthy() below disarms it.
	updateManager.StartGuard()
	startUpdateAutoCheck()
	if !utils.ValidateListeningAddress(*webUIPort) {
		fmt.Println("Malformed -port (listening address) paramter. Do you mean -port=:" + *webUIPort + "?")
		os.Exit(0)
	}

	//-webui_tls wins; without it the stored choice, HTTPS for a new installation, plain HTTP for an existing one
	resolveWebUITLS() //webuihttps_api.go

	switch *webUITLSMode {
	case webuitls.ModeOff, webuitls.ModeAuto, webuitls.ModeCustom:
	default:
		fmt.Println("Invalid -webui_tls value. Use off, auto or custom.")
		os.Exit(1)
	}

	//First Dunree start on this config folder: an existing install gets one copy aside before anything writes to it (dunreecompat.go)
	runDunreeFirstStart(CONF_FOLDER, *path_database, baselineProbe)

	if *enableAutoUpdate {
		fmt.Println("Checking required config update")
		update.RunConfigUpdateInDir(CONF_FOLDER, 0, configVersionInt())
	}

	runConfigSchemaMigration() //stamp / migrate the config folder before any module reads it (confpack.Migrate)

	SetupCloseHandler()

	//Read or create the system uuid
	uuidRecord := *path_uuid
	if !utils.FileExists(uuidRecord) {
		newSystemUUID := uuid.New().String()
		os.WriteFile(uuidRecord, []byte(newSystemUUID), 0775)
	}
	uuidBytes, err := os.ReadFile(uuidRecord)
	if err != nil {
		SystemWideLogger.PrintAndLog("ZeroTier", "Unable to read system uuid from file system", nil)
		panic(err)
	}
	nodeUUID = string(uuidBytes)

	//Cluster / HA settings (inert unless a cluster secret is configured)
	initCluster()

	//Create a new webmin mux, plugin mux and csrf middleware layer
	webminPanelMux = http.NewServeMux()
	pluginAPIMux := http.NewServeMux()
	csrfMiddleware = newAdminCSRF([]byte(clusterMgr.InstallKeyFor(cluster.PurposeAdminCSRF)), webUITLSEnabled()) //dunreecompat.go: also accepts the CSRF cookie name of an upgraded install; admincsrf.go: origin check per request (plain HTTP, HTTPS, behind a proxy)

	//Prepare web UI TLS (if enabled) before modules start, as plugins need the loopback port
	var webUICert *webuitls.CertInfo
	if webUITLSEnabled() {
		webUICert, err = webuitls.EnsureCertOpts(filepath.Join(*path_conf, "webui"), *webUITLSMode, webUICertOptions())
		if err != nil {
			log.Fatal("Unable to prepare web UI TLS certificate: ", err)
		}
		webUICertInfo = webUICert
		startWebUICertRenewal()
		fleetTLSCert = webUICert //the Fleet node listener (-fleet_port) uses the same certificate
		webUILoopbackListener, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			log.Fatal("Unable to open loopback listener for plugins: ", err)
		}
		//The isolated plugin pages (opt-in) are shown inside the HTTPS admin page, so they need TLS too
		pluginUIListenerWrap = func(ln net.Listener) net.Listener {
			return webuitls.NewSniffListener(ln, webuitls.ServerTLSConfig(webUICert))
		}
	}

	//Startup all modules, see start.go
	startupSequence()
	startLiveSampler() //one goroutine, one tick every 5 s: history for the Traffic map Tune panel (livetune.go)

	//The Secure flag of the session cookie believes X-Forwarded-Proto only from a trusted proxy (mod/auth/secure.go)
	auth.SetTrustedProxyCheck(func(ip string) bool { return accessController != nil && accessController.IsTrustedProxy(ip) })

	//Initiate APIs
	requireAuth = !(*noauth)
	if *noauth {
		//With -noauth every client that can reach the port is the administrator (see noauthguard.go)
		allowOn := adminAllowMgr != nil && adminAllowMgr.Active()
		if why := noauthRefusal(*webUIPort, allowOn, *noauthUnsafeOK); why != "" {
			SystemWideLogger.PrintAndLog("auth", "REFUSED: "+why, nil)
			fmt.Fprintln(os.Stderr, "Dunree: "+why)
			os.Exit(1)
		}
		if _, loop := posture.ParseListenAddr(*webUIPort); !loop {
			SystemWideLogger.PrintAndLog("auth", "WARNING: -noauth is set and the management interface ("+*webUIPort+") is not limited to this machine: it is open only because the admin allow-list is on or -noauth_unsafe_ok was given. Anyone who is allowed to reach that port is the administrator.", nil)
		}
	}
	initAPIs(webminPanelMux)
	initRestAPI(pluginAPIMux)

	// Create a entry mux to accept all management interface requests
	entryMux := http.NewServeMux()
	entryMux.Handle("/plugin/", pluginAPIMux)                                                                   //For plugins API access
	mountAPIv1(entryMux)                                                                                        //REST API (/api/v1), Bearer token auth, outside cookie+CSRF stack
	entryMux.Handle("/", secAuditWrap(historyWrap(clusterMgr.GuardLocalEdits(csrfMiddleware(webminPanelMux))))) //For webmin UI access, require csrf token
	//Cluster sync endpoints authenticate with an HMAC bearer token (404 unless role=primary)
	registerAbuseRemoteAPI(entryMux) //Token authenticated ban/unban API for external tools
	entryMux.Handle(cluster.SnapshotPath, clusterMgr.SyncHandler())
	entryMux.Handle(cluster.HeartbeatPath, clusterMgr.SyncHandler())
	//One-time link code exchange of the floating IP scripts: 404 unless this node is the primary and a code is live
	entryMux.Handle(cluster.JoinPath, clusterMgr.JoinHandler())
	//Fleet hub endpoints (join token / per node key authentication, 404 unless role=hub)
	entryMux.Handle(cluster.FleetJoinPath, clusterMgr.FleetHandler())
	entryMux.Handle(cluster.FleetConfigPath, clusterMgr.FleetHandler())
	entryMux.Handle(cluster.FleetHeartbeatPath, clusterMgr.FleetHandler())

	// Start the reverse proxy server in go routine
	go func() {
		ReverseProxyInit()
	}()

	// Wait for dynamicProxyRouter to be initialized before proceeding
	// See ReverseProxyInit() in reverseproxy.go
	<-dynamicProxyRouterReady

	//Start the finalize sequences
	finalSequence()
	startCluster()
	startHistory()
	startMetrics()

	//a browser that still holds the session cookie under the name of an upgraded install stays logged in (mod/auth/legacy_session.go)
	var adminHandler http.Handler = adminHandlerWithAllowList(authAgent.LegacySessionMiddleware(entryMux)) //pass-through unless an allow-list is set
	if webUICert != nil {
		webUIFingerprint = webUICert.Fingerprint
		if *webUIHSTS {
			guarded := adminHandler
			adminHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS != nil {
					w.Header().Set("Strict-Transport-Security", "max-age=31536000")
				}
				guarded.ServeHTTP(w, r)
			})
		}
		// Plugins talk to Dunree over plain HTTP on a loopback-only port
		go func() {
			if err := newAdminHTTPServer(newPluginLoopbackHandler(pluginAPIMux)).Serve(webUILoopbackListener); err != nil {
				SystemWideLogger.PrintAndLog("webui", "Plugin loopback listener stopped", err)
			}
		}()
		ln, err := net.Listen("tcp", *webUIPort)
		if err != nil {
			log.Fatal(err)
		}
		host := "localhost"
		if !strings.HasPrefix(*webUIPort, ":") {
			host = strings.TrimSuffix(*webUIPort, ":"+portOf(*webUIPort))
		}
		SystemWideLogger.Println(SYSTEM_NAME + " started. Visit control panel at https://" + host + ":" + portOf(*webUIPort))
		SystemWideLogger.Println("Web UI certificate SHA-256 fingerprint: " + webUICert.Fingerprint)
		if webUICert.CA != nil {
			SystemWideLogger.Println("Dunree local CA (trust this once on each device to install the app): SHA-256 " + webUICert.CA.Fingerprint())
		}
		//The admin listener is bound and the proxy router is initialised: this start is healthy, so confirm a
		//pending in-app update. Without this the HTTPS admin path never confirmed it and every update was
		//rolled back after 90 seconds.
		updateManager.MarkHealthy()
		SystemWideLogger.Println("Plain HTTP requests on this port are redirected to HTTPS. Plugins use loopback " + webUILoopbackListener.Addr().String())
		serviceReady() //Windows service: report "running" (no-op otherwise)
		announceReady(ln.Addr().String())
		err = newAdminHTTPServer(adminHandler).Serve(webuitls.NewSniffListener(ln, webuitls.ServerTLSConfig(webUICert)))
		if err != nil {
			log.Fatal(err)
		}
		return
	}

	if strings.HasPrefix(*webUIPort, ":") {
		//Bind to all interfaces, issue #672
		SystemWideLogger.Println(SYSTEM_NAME + " started. Visit control panel at http://localhost" + *webUIPort)
	} else {
		SystemWideLogger.Println(SYSTEM_NAME + " started. Visit control panel at http://" + *webUIPort)
	}

	if w := plainAdminWarning(*webUIPort); w != "" {
		SystemWideLogger.Println(w)
	}

	listener, err := net.Listen("tcp", *webUIPort)
	if err != nil {
		log.Fatal(err)
	}
	//Admin HTTP listener is bound and the proxy router is initialised: this
	//start is healthy, so confirm a pending in-app update.
	updateManager.MarkHealthy()

	serviceReady() //Windows service: report "running" (no-op otherwise)
	announceReady(listener.Addr().String())
	err = newAdminHTTPServer(adminHandler).Serve(listener)

	if err != nil {
		log.Fatal(err)
	}
}

// webUITLSEnabled reports whether the management interface is served over HTTPS
func webUITLSEnabled() bool {
	return *webUITLSMode == webuitls.ModeAuto || *webUITLSMode == webuitls.ModeCustom
}

func portOf(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return strings.TrimPrefix(addr, ":")
	}
	return port
}

// plainAdminWarning is the start-up warning for a control panel served over plain HTTP to other computers
func plainAdminWarning(addr string) string {
	if _, loopback := posture.ParseListenAddr(addr); loopback {
		return ""
	}
	return "WARNING: the control panel answers over plain HTTP on " + addr + ", so passwords cross the network unencrypted. " +
		"Turn HTTPS on under System > Utilities > Security (or start with -webui_tls auto), or limit it to this machine with -port=127.0.0.1:8000."
}
