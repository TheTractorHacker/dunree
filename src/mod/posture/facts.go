package posture

import (
	"net/netip"
	"time"
)

// Facts is a snapshot of everything the checks look at. A nil section means the
// host could not determine it, and the checks that need it report unknown.
type Facts struct {
	Now time.Time

	Admin    *AdminFacts
	Proxy    *ProxyFacts
	Certs    *CertFacts
	WAF      *WAFFacts
	Abuse    *AbuseFacts
	Access   *AccessFacts
	Bots     *BotFacts
	Tokens   *TokenFacts
	SSO      *SSOFacts
	Updater  *UpdaterFacts
	Backup   *BackupFacts
	Notify   *NotifyFacts
	ECH      *ECHFacts
	Tools    *ToolFacts
	Visitors *VisitorFacts
	Cluster  *ClusterFacts
	Deploy   *DeployFacts
	NetPlan  *NetPlanFacts
}

// DeployFacts: the deployment role (mod/deployrole). Role "standalone" is the default and is never judged.
type DeployFacts struct {
	Role           string // standalone | external | internal
	HardenHeaders  bool   // forwarded header hardening is active (role external/internal, or opted in)
	PeerGate       bool   // internal role: only trusted proxies and direct-access networks may connect
	TrustedProxies int
}

// AdminFacts: the management interface
type AdminFacts struct {
	AuthRequired  bool     // false with -noauth
	TLSMode       string   // off | auto | custom
	ListenAddr    string   // the -port value, e.g. ":8000" or "127.0.0.1:8000"
	AllInterfaces bool     // bound to every interface
	Loopback      bool     // bound to a loopback address only
	AllowList     int      // entries of the admin listener allow-list (0 = none, no restriction)
	Admins        int      // enabled admin accounts
	NoTwoFactor   []string // enabled admin accounts that sign in with a password only
}

// RuleFacts: one proxy rule (host rule) or the default site
type RuleFacts struct {
	TargetsAdmin bool // an upstream or virtual directory resolves to this instance's own admin listener
	Name         string
	Disabled     bool
	IsDefault    bool   // the default site (root), excluded from per rule counts
	WAFMode      string // off | detection_only | block
	WAFOrigin    string // where the mode comes from: inherit (central policy), off, detection_only, block, profile, custom
	RateLimit    bool
	AuthMethod   string // none | basic | forward | oauth2 | zorxauth
	// AccessLimited is true when the access rule of this proxy rule has an IP/country allow list switched on
	AccessLimited  bool
	UptimeMonitor  bool
	HSTSMaxAge     int64
	Logging        bool
	BlockExploits  bool
	ChallengeBand  bool // the WAF challenge band is configured
	ChallengeReady bool // ... and a CAPTCHA provider can serve it
	RequireCaptcha bool
	CaptchaKeysOK  bool   // provider keys present (or provider needs none)
	BotPolicy      string // "", on, off
	ForwardAuthURL string
	Wildcard       bool // host contains a wildcard
	// TLSVerifyOff: an HTTPS upstream (or virtual directory) of this rule is reached with certificate verification
	// switched off and no private CA or pin configured to replace it
	TLSVerifyOff bool
}

// ProxyFacts: the reverse proxy listener and its rules
type ProxyFacts struct {
	UseTLS             bool
	Port               int
	ListenOnPort80     bool
	ForceHTTPSRedirect bool
	MinTLSVersion      string // "1.0", "1.1", "1.2", "1.3" or "" (unset = Go default 1.2)
	DevelopmentMode    bool
	SanitiseClientIP   bool
	DefaultSite        string // human readable: "static web server", "reverse proxy", "redirect", "404 page", "no response"
	DefaultSiteProxies bool   // the default site forwards unknown host names to an upstream
	Rules              []RuleFacts
}

// HostRules returns the enabled host rules (no default site, no disabled rule)
func (p *ProxyFacts) HostRules() []RuleFacts {
	var out []RuleFacts
	for _, r := range p.Rules {
		if !r.IsDefault && !r.Disabled {
			out = append(out, r)
		}
	}
	return out
}

// HostCert is the certificate verdict for one served host name
type HostCert struct {
	Host     string
	State    string // ok | selfsigned | fallback | missing | expired | mismatch (tlscert.Cert*)
	DaysLeft int    // only meaningful when NotAfter is set
	NotAfter time.Time
}

// CertFacts: certificates actually served for the proxy rules
type CertFacts struct {
	Hosts   []HostCert
	Skipped int // host names that cannot carry a public certificate and were not checked (wildcards, IP addresses)
	Stored  int // certificates in the store
}

// WAFFacts: the central WAF policy
type WAFFacts struct {
	PolicyEnabled          bool
	DefaultMode            string
	ParanoiaLevel          int
	InboundThreshold       int
	IgnoreAnalyticsCookies bool
}

// AbuseFacts: the auto-ban engine
type AbuseFacts struct {
	Enabled          bool
	EnabledDetectors []string
	TotalDetectors   int
}

// AccessFacts: the default access rule
type AccessFacts struct {
	TrustProxyHeadersOnly bool
	BlacklistEnabled      bool
	WhitelistEnabled      bool
	TrustedProxies        int
}

// BotFacts: bot (User-Agent) rules
type BotFacts struct {
	Enabled           bool
	EnabledCategories int
}

// Token is an API token, without any secret
type Token struct {
	Name     string
	Scope    string
	Created  time.Time
	LastUsed time.Time // zero = never
	Expires  time.Time // zero = never
	Revoked  bool
	Expired  bool
}

// TokenFacts: API tokens
type TokenFacts struct{ Tokens []Token }

// SSOURL is a URL used by an SSO provider or a forward-auth rule
type SSOURL struct {
	Owner string // provider or rule name
	Kind  string // issuer, token endpoint, forward-auth ...
	URL   string
}

// SSOFacts: URLs the SSO integrations talk to
type SSOFacts struct {
	Providers int
	URLs      []SSOURL
}

// UpdaterFacts: update state from the local cache; never from a network call
type UpdaterFacts struct {
	Offline         bool
	Checked         bool      // a release list is cached
	CheckedAt       time.Time // when the cache was filled
	UpdateAvailable bool
	Latest          string
	Current         string
	Channel         string
}

// BackupFacts: backups Dunree knows about (pre-update backups)
type BackupFacts struct {
	Count  int
	Latest time.Time
}

// NotifyFacts: notification channels
type NotifyFacts struct {
	Channels int // enabled channels
	Webhooks int // enabled webhooks
	Command  bool
}

// ECHFacts: Encrypted Client Hello
type ECHFacts struct {
	Enabled    bool
	PublicName string
	CertState  string // tlscert.Cert* state of the public name
	CertReason string
}

// ToolFacts: optional features that widen the attack surface
type ToolFacts struct {
	ForwardProxy  bool
	ForwardPort   int
	WebSSHLoop    bool // -sshlb
	SoftwareNamed bool // unknown hosts and backends are told which software this is

	ExposedCertNames []string // names anyone can read from the default certificate ("refuse unknown names" off)
	StaticOpen       bool     // the static web server runs and answers on every network interface
	StaticListing    bool     // ... and lists the content of folders
	LogUnlimited     bool     // the log file has no size limit

	RestrictTools   bool // destination restriction for the diagnostic tools (mod/destguard)
	AllowedBackends int  // entries of the allowed backend destinations list

	BackendViolations []string // existing upstreams / stream targets that the allowed backend list would refuse (capped)
}

// VisitorFacts: how clients reached the proxy (used to detect a CDN in front)
type VisitorFacts struct {
	Via   map[string]int // direct | cloudflare | proxy
	Total int
}

// ClusterFacts: HA / Fleet role
type ClusterFacts struct{ Role string }

// PlanPorts is an inclusive port range of the network plan
type PlanPorts struct{ Lo, Hi int }

// PlanDest is an allowed backend entry of the network plan (Ports empty = any port)
type PlanDest struct {
	Prefix netip.Prefix
	Ports  []PlanPorts
}

// BackendFact is one backend destination of a proxy rule, virtual directory or stream proxy. Addr is valid only
// when the target is written as an IP address: names are never resolved here (no network calls), they are
// counted as unchecked. Port is the one that is really dialled (443 with TLS, 80 without, when not written).
type BackendFact struct {
	Rule string
	Host string
	Addr netip.Addr
	Port int
}

// NetPlanFacts: the network plan (mod/netplan) and the real configuration it is compared with. Declared is
// false until the administrator saves a plan; the checks that compare against it then do not apply. Facts that
// do not need a plan (trusted proxy ranges, backend addresses, the admin listener) are always filled in.
type NetPlanFacts struct {
	Declared bool
	Role     string // standalone | external | internal

	ProxyCIDRs, MgmtCIDRs, AppCIDRs []netip.Prefix
	TrustedUpstream                 []netip.Prefix // declared upstream proxies
	AdminAccess                     []netip.Prefix // declared extra admin access
	AppPorts                        []PlanPorts
	AllowedDecl                     []PlanDest // declared allowed backend destinations

	ActualTrusted []netip.Prefix // the trusted proxy list in force
	AdminAllow    []netip.Prefix // the admin listener allow-list in force
	GuardHasList  bool           // the allowed backend list (Network exposure) is in use
	GuardEntries  []netip.Prefix // ... and what it allows
	Backends      []BackendFact
	Unresolved    int // backends written as host names (not checked)
}
