package main

/*
	Type and flag definations

	This file contains all the type and flag definations
	Author: tobychui
*/

import (
	"embed"
	"flag"
	"net"
	"net/http"
	"time"

	"github.com/TheTractorHacker/dunree/mod/auth/sso/oauth2"
	"github.com/TheTractorHacker/dunree/mod/brand"

	"github.com/TheTractorHacker/dunree/mod/access"
	"github.com/TheTractorHacker/dunree/mod/acme"
	"github.com/TheTractorHacker/dunree/mod/auth"
	"github.com/TheTractorHacker/dunree/mod/auth/sso/forward"
	"github.com/TheTractorHacker/dunree/mod/auth/sso/zorxauth"
	"github.com/TheTractorHacker/dunree/mod/blocklog"
	"github.com/TheTractorHacker/dunree/mod/database"
	"github.com/TheTractorHacker/dunree/mod/dockerux"
	"github.com/TheTractorHacker/dunree/mod/dynamicproxy/loadbalance"
	"github.com/TheTractorHacker/dunree/mod/dynamicproxy/redirection"
	"github.com/TheTractorHacker/dunree/mod/forwardproxy"
	"github.com/TheTractorHacker/dunree/mod/geodb"
	"github.com/TheTractorHacker/dunree/mod/info/logger"
	"github.com/TheTractorHacker/dunree/mod/info/logviewer"
	"github.com/TheTractorHacker/dunree/mod/mdns"
	"github.com/TheTractorHacker/dunree/mod/netstat"
	"github.com/TheTractorHacker/dunree/mod/pathrule"
	"github.com/TheTractorHacker/dunree/mod/plugins"
	"github.com/TheTractorHacker/dunree/mod/sshprox"
	"github.com/TheTractorHacker/dunree/mod/statistic"
	"github.com/TheTractorHacker/dunree/mod/statistic/analytic"
	"github.com/TheTractorHacker/dunree/mod/streamproxy"
	"github.com/TheTractorHacker/dunree/mod/tlscert"
	"github.com/TheTractorHacker/dunree/mod/updater"
	"github.com/TheTractorHacker/dunree/mod/uptime"
	"github.com/TheTractorHacker/dunree/mod/visitors"
	"github.com/TheTractorHacker/dunree/mod/webserv"
)

const (
	/* Build Constants */
	// SYSTEM_NAME is the product name in the log and on the command line. It is not the admin
	// session cookie any more (ADMIN_SESSION_COOKIE, dunreecompat.go).
	SYSTEM_NAME = brand.Name
	// PRODUCT_VERSION is the Dunree version: what -version, the log, the About page, the API and
	// the update page show, and what the updater compares with Dunree releases.
	PRODUCT_VERSION = brand.Version
	// COMPAT_VERSION is the version of the code base Dunree is derived from. It is not shown as
	// the version of the product. It keeps feeding what was written for that number line: the
	// config migrations (conf/version, 336), the version field of backup manifests and the
	// zoraxy_version plugins built with the earlier SDK read. // legacy-compat
	COMPAT_VERSION = brand.BasedOnVersion

	/* System Constants */
	WEBSERV_DEFAULT_PORT         = 5487
	MDNS_HOSTNAME_PREFIX         = "dunree_" /* Follow by node UUID */
	MDNS_LEGACY_HOSTNAME_PREFIX  = "zoraxy_" /* also announced while the legacy names are on, see mdnsnames.go */ // legacy-compat
	MDNS_IDENTIFY_DEVICE_TYPE    = "Network Gateway"
	MDNS_IDENTIFY_DOMAIN         = "dunree.local"
	MDNS_IDENTIFY_VENDOR         = "Foley IT"
	MDNS_SCAN_TIMEOUT            = 30 /* Seconds */
	MDNS_SCAN_UPDATE_INTERVAL    = 15 /* Minutes */
	GEODB_CACHE_CLEAR_INTERVAL   = 15 /* Minutes */
	CSRF_COOKIENAME              = "dunree_csrf"
	LOG_PREFIX                   = "zr"
	LOG_EXTENSION                = ".log"
	STATISTIC_AUTO_SAVE_INTERVAL = 600 /* Seconds */
)

/* System Startup Flags */
var (
	webUIPort                  = flag.String("port", ":8000", "Management web interface listening port")
	databaseBackend            = flag.String("db", "auto", "Database backend to use (leveldb, boltdb, auto) Note that fsdb will be used on unsupported platforms like RISCV")
	webUITLSMode               = flag.String("webui_tls", "off", "HTTPS for the management web interface: off (plain HTTP), auto (certificate generated into <conf>/webui/), custom (use your own <conf>/webui/webui.crt and webui.key). Without this flag: auto for a new installation, off for an existing one, or what was chosen in the admin interface")
	webUIHSTS                  = flag.Bool("webui_hsts", false, "Send HSTS header on the management web interface when -webui_tls is enabled (off by default, not recommended with self-signed certificates)")
	noauth                     = flag.Bool("noauth", false, "Disable authentication for management interface (refused unless -port is 127.0.0.1/localhost, or the admin allow-list is on, or -noauth_unsafe_ok is given)")
	noauthUnsafeOK             = flag.Bool("noauth_unsafe_ok", false, "Let -noauth start on a management port that other machines can reach (DANGER: anyone who can reach the port is the administrator)")
	openSetup                  = flag.Bool("open_setup", false, "Let any client create the first admin account without the setup token (old behaviour; by default only this machine or a client with the token printed at startup can)")
	showver                    = flag.Bool("version", false, "Show version of this server")
	allowSshLoopback           = flag.Bool("sshlb", false, "Allow loopback web ssh connection (DANGER)")
	resetAdminAllowList        = flag.Bool("reset_admin_allowlist", false, "Recovery: clear the admin listener allow-list (Security Center > Network exposure) before the admin port starts serving, then continue. Use when an allow-list locked you out; remove the flag afterwards")
	allowMdnsScanning          = flag.Bool("mdns", true, "Enable mDNS scanner and transponder")
	mdnsName                   = flag.String("mdnsname", "", "mDNS name, leave empty to use default (dunree_{node-uuid}.local; zoraxy_{node-uuid} is announced as well while the legacy names are on)")
	runningInDocker            = flag.Bool("docker", false, "Run Dunree in docker compatibility mode")
	enableHighSpeedGeoIPLookup = flag.Bool("fastgeoip", true, "Enable high speed geoip lookup, disable this if you are using a very small memory footprint device")
	enableAutoUpdate           = flag.Bool("cfgupgrade", true, "Enable auto config upgrade if breaking change is detected")

	/* Acme Configuration Flags */
	acmeAutoRenewInterval = flag.Int("autorenew", 86400, "ACME auto TLS/SSL certificate renew check interval (seconds)")
	acmeCertAutoRenewDays = flag.Int("earlyrenew", 30, "Number of days to early renew a soon expiring certificate (days)")
	acmeTestMode          = flag.Bool("acmetestmode", false, "Run ACME in test/staging mode")
	acmeKeyFileMode       = flag.String("acmekeymode", "0600", "File mode for ACME private key files (octal)")
	acmePublicFileMode    = flag.String("acmepublicmode", "0644", "File mode for ACME certificate and metadata files (octal)")

	/* Logging Configuration Flags */
	enableLog = flag.Bool("enablelog", true, "Enable system wide logging, set to false for writing log to STDOUT only")

	/* Statistics Configuration Flags */
	statsMaxEntriesPerMap = flag.Int("stats_max_entries", 20000, "Soft-cap per-dimension statistics maps at N entries; when exceeded the entries with the lowest request counts are dropped first (0 = unbounded)")

	/* Default Configuration Flags */
	defaultInboundPort          = flag.Int("default_inbound_port", 443, "Default web server listening port")
	defaultEnableInboundTraffic = flag.Bool("default_inbound_enabled", true, "If web server is enabled by default")

	/* Proxy Timeout Configuration Flags */
	proxyReadHeaderTimeout = flag.Int("readheadertimeout", 30, "Proxy server read header timeout in seconds (0 = disabled)")
	proxyWriteTimeout      = flag.Int("writetimeout", 0, "Proxy server write timeout in seconds (0 = disabled, recommended for long-running requests)")
	proxyIdleTimeout       = flag.Int("idletimeout", 300, "Proxy server idle keep-alive connection timeout in seconds (0 = disabled)")

	/* Graceful stop */
	shutdownDrain = flag.Int("shutdown_drain", 8, "Seconds to let in-flight proxy requests finish when Dunree stops (SIGTERM, restart, update) before they are cut (capped at 15 on SIGTERM, 10 for the updater). Fits the 10 s grace of docker stop. 0 = stop at once without draining")

	/* HTTP/2 Configuration Flags */
	proxyDisableHttp2       = flag.Bool("disablehttp2", false, "Disable HTTP/2 on the TLS listener and serve HTTP/1.1 only")
	proxyH2MaxStreams       = flag.Uint("h2_max_concurrent_streams", 0, "HTTP/2 max concurrent streams per connection (0 = Go default)")
	proxyH2ConnBufferSize   = flag.Int("h2_conn_buffer", 0, "HTTP/2 max upload buffer per connection in bytes, min 65536 (0 = Go default)")
	proxyH2StreamBufferSize = flag.Int("h2_stream_buffer", 0, "HTTP/2 max upload buffer per stream in bytes, min 65536 (0 = Go default)")

	/* HTTP/3 (QUIC) Configuration Flags */
	proxyH3MaxStreams = flag.Uint("h3_max_concurrent_streams", 0, "HTTP/3 max concurrent streams per connection (0 = quic-go default)")

	/* Path Configuration Flags */
	path_database               = flag.String("dbpath", "./sys.db", "Database path")
	path_conf                   = flag.String("conf", "./conf", "Configuration folder path")
	path_tmp                    = flag.String("tmp", "./tmp", "Temporary folder path")
	path_uuid                   = flag.String("uuid", "./sys.uuid", "sys.uuid file path")
	path_logFile                = flag.String("log", "./log", "Log folder path")
	path_webserver              = flag.String("webroot", "./www", "Static web server root folder. Only allow change in start paramters")
	path_plugin                 = flag.String("plugin", "./plugins", "Plugin folder path")
	plugin_user                 = flag.String("plugin_user", "", "Run plugin processes as this OS user (name or uid, Unix only, Dunree must run as root). Default: same user as Dunree")
	plugin_isolate_new_installs = flag.Bool("plugin_isolate_new_installs", true, "A new installation starts with the plugin pages isolated (served from the admin port plus one). false: a new installation starts with them not isolated (use it where the next port is taken, for example a second instance on the next port)")
	plugin_allow_new_privs      = flag.Bool("plugin_allow_new_privs", false, "Linux: let plugin processes gain privileges through set-uid programs or file capabilities. By default plugins start with no_new_privs set")
	plugin_group                = flag.String("plugin_group", "", "Group for plugin processes started with -plugin_user (name or gid). Default: the user's primary group")
	plugin_port_probe           = flag.Bool("plugin_port_probe", false, "Plugin status: open a TCP connection to the port of each running plugin whenever plugins are listed (at most once per 2 s per plugin) to show Starting / Not listening in every listing (API, side menu). Default: off, only the Plugin Manager page makes that connection, while it is shown")
	plugin_index_key            = flag.String("plugin_index_pubkey", "", "File with the ed25519 public key (PEM) of the signed plugin index. Default: the key of the plugin safety settings in the Plugin Manager, if any. Never the release key")

	/* Maintaince & Development Function Flags */
	geoDbUpdate       = flag.Bool("update_geoip", false, "Download the latest GeoIP data and exit")
	development_build = flag.Bool("dev", false, "Use external web folder for UI development and enable verbose logging")
	updateRepo        = flag.String("update_repo", updater.DefaultRepo, "GitHub repository (owner/name) the Update page fetches releases from")
	updaterWatchdog   = flag.String("updater_watchdog", "", "Internal: run the post-update rollback watchdog for the given pending-update marker and exit")
	reset_account     = flag.Bool("reset_ac", false, "Reset admin account username and password to default and exit")
	reset2FA          = flag.String("reset_2fa", "", "Recovery: switch two-step sign-in off for this admin account and exit (stop Dunree first; the password stays)")
	compactDatabase   = flag.Bool("compact-db", false, "Compact the BoltDB database file given by -dbpath offline (stop Dunree first), keep a timestamped backup next to it and exit")
)

/* Global Variables and Handlers */
var (
	/* System */
	nodeUUID    = "generic" //System uuid in uuidv4 format, load from database on startup
	bootTime    = time.Now().Unix()
	requireAuth = true //Require authentication for webmin panel, override from flag

	/* Path variables initialized after flag parsing */
	TMP_FOLDER                 string //Temporary folder path
	ACME_AUTORENEW_CONFIG_PATH string //ACME auto renew configuration path
	CONF_FOLDER                string //Configuration folder path
	CONF_HTTP_PROXY            string //HTTP proxy configuration path
	CONF_STREAM_PROXY          string //Stream proxy configuration path
	CONF_CERT_STORE            string //Certificate store path
	CONF_REDIRECTION           string //Redirection configuration path
	CONF_ACCESS_RULE           string //Access rule configuration path
	CONF_PATH_RULE             string //Path rule configuration path
	CONF_PLUGIN_GROUPS         string //Plugin groups configuration path
	CONF_GEODB_PATH            string //GeoIP database path
	CONF_LOG_CONFIG            string //Log configuration path
	CONF_TRUSTED_PROXIES       string //Trusted proxy IPs configuration path
	CONF_WAF_CENTRAL           string //Central WAF policy and profiles (replicated by cluster snapshots)

	/* mDNS */
	previousmdnsScanResults = []*mdns.NetworkHost{}
	mdnsTickerStop          chan bool

	/*
		Binary Embedding File System
	*/
	//go:embed web/*
	webres embed.FS

	/*
		Handler Modules
	*/
	updateManager         *updater.Manager                //In-app updater (Update page)
	sysdb                 *database.Database              //System database
	authAgent             *auth.AuthAgent                 //Authentication agent
	tlsCertManager        *tlscert.Manager                //TLS / SSL management
	redirectTable         *redirection.RuleTable          //Handle special redirection rule sets
	webminPanelMux        *http.ServeMux                  //Server mux for handling webmin panel APIs
	pluginUIListenerWrap  func(net.Listener) net.Listener //wraps the listener of the isolated plugin pages in TLS when the web UI uses TLS (set in main.go)
	webUILoopbackListener net.Listener                    //Loopback-only plain HTTP listener for plugins, only used when web UI TLS is enabled
	csrfMiddleware        func(http.Handler) http.Handler //CSRF protection middleware

	pathRuleHandler    *pathrule.Handler         //Handle specific path blocking or custom headers
	geodbStore         *geodb.Store              //GeoIP database, for resolving IP into country code
	accessController   *access.Controller        //Access controller, handle black list and white list
	netstatBuffers     *netstat.NetStatBuffers   //Realtime graph buffers
	statisticCollector *statistic.Collector      //Collecting statistic from visitors
	visitorTracker     *visitors.Tracker         //Per client IP visitor list (who visited, when, via which CDN)
	blockLog           *blocklog.Log             //Bounded log of the requests Dunree rejected, and why
	uptimeMonitor      *uptime.Monitor           //Uptime monitor service worker
	mdnsScanner        *mdns.MDNSHost            //mDNS discovery services
	webSshManager      *sshprox.Manager          //Web SSH connection service
	streamProxyManager *streamproxy.Manager      //Stream Proxy Manager for TCP / UDP forwarding
	acmeHandler        *acme.ACMEHandler         //Handler for ACME Certificate renew
	acmeAutoRenewer    *acme.AutoRenewer         //Handler for ACME auto renew ticking
	staticWebServer    *webserv.WebServer        //Static web server for hosting simple stuffs
	forwardProxy       *forwardproxy.Handler     //HTTP Forward proxy, basically VPN for web browser
	loadBalancer       *loadbalance.RouteManager //Global scope loadbalancer, store the state of the lb routing
	pluginManager      *plugins.Manager          //Plugin manager for managing plugins

	//Plugin auth related
	pluginApiKeyManager *auth.APIKeyManager //API key manager for plugin authentication

	//Authentication Provider
	forwardAuthRouter *forward.AuthRouter  // Forward Auth router for Authelia/Authentik/etc authentication
	oauth2Router      *oauth2.OAuth2Router //OAuth2Router router for OAuth2Router authentication
	zorxAuthRouter    *zorxauth.AuthRouter //ZorxAuth router for ZorxAuth SSO authentication

	//Helper modules
	AnalyticLoader    *analytic.DataLoader  //Data loader for Dunree Analytic
	DockerUXOptimizer *dockerux.UXOptimizer //Docker user experience optimizer, community contribution only
	SystemWideLogger  *logger.Logger        //Logger for Dunree
	LogViewer         *logviewer.Viewer     //Log viewer HTTP handlers
)
