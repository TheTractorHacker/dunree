package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/TheTractorHacker/dunree/mod/cluster/vip"
	"github.com/TheTractorHacker/dunree/mod/installkey"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Roles of a node.
const (
	RoleStandalone = "standalone"
	RolePrimary    = "primary"
	RoleFollower   = "follower"
)

const (
	DefaultSyncInterval = 60
	MinSyncInterval     = 10
	MaxSyncInterval     = 3600
	configFileName      = "cluster.json"
)

// Config is persisted in <conf>/cluster.json (mode 0600; it holds the secret).
// The file is node local and is never synced.
type Config struct {
	Role                string   `json:"role"`
	Secret              string   `json:"secret,omitempty"`
	PrimaryURL          string   `json:"primaryUrl,omitempty"`
	PrimaryFingerprint  string   `json:"primaryFingerprint,omitempty"` //optional SHA-256 pin of the primary admin TLS leaf certificate
	SyncIntervalSeconds int      `json:"syncIntervalSeconds,omitempty"`
	SyncCerts           bool     `json:"syncCerts,omitempty"`
	OwnWebUICA          bool     `json:"ownWebUICA,omitempty"`        //primary: do NOT share the admin page's local CA with the followers (each server then has its own CA and a device trusts each server separately)
	SyncSettings        bool     `json:"syncSettings,omitempty"`      //primary: also offer the database-stored settings (listener, SSO providers, ZorxAuth users)
	KeepLocalListener   bool     `json:"keepLocalListener,omitempty"` //follower: keep this node's own listening ports when settings are synced
	SharedSSOSessions   bool     `json:"sharedSsoSessions,omitempty"` //any role, off by default: SSO portal (ZorxAuth) sessions become signed tokens every node with the same secret accepts (needs a restart)
	HealthDisabled      bool     `json:"healthDisabled,omitempty"`
	HealthAllow         []string `json:"healthAllow,omitempty"`
	// VIPLocal holds the node-local overrides of the floating IP (never synced, see vip_store.go). Absent = auto-detect everything.
	VIPLocal *vip.Local `json:"vipLocal,omitempty"`
}

// Options configures a Manager.
type Options struct {
	ConfDir    string
	NodeID     string //stable id of this node (the node UUID)
	NodeName   string
	Version    string //Dunree version
	FlagSecret string //value of -cluster_secret, wins over the file
	// InstallSecret is the per-install secret (mod/installkey) that signs user facing session keys when no
	// cluster secret is set. Empty = NewManager loads or creates it in ConfDir.
	InstallSecret   string
	AllowLocalEdits bool //-cluster_allow_local_edits
	// Reload is called after a follower applied new files. It should make the
	// process pick them up (Dunree restarts itself). Returning an error rolls
	// the files back.
	Reload func() error
	// Validate optionally checks a snapshot against the real config schemas
	// before anything is written (JSON validity is always checked).
	Validate func(p *Payload) error
	// ExportSettings returns the database-stored settings a primary offers
	// when Config.SyncSettings is on: file name ("sso.json") to JSON content.
	// The result must be deterministic (it is part of the content hash). Nil
	// means this build cannot sync settings.
	ExportSettings func() (map[string][]byte, error)
	Logf           func(format string, a ...any)
	Now            func() time.Time
	// HTTPClient is used by followers and fleet nodes; nil builds one from the config.
	HTTPClient *http.Client
	// Actor names the admin who issued a hub action (audit log). Optional.
	Actor func(r *http.Request) string
	// Stats returns the bounded telemetry a fleet node reports in its
	// heartbeat. Optional.
	Stats func() NodeStats
	// HubFingerprint returns the SHA-256 fingerprint of this node's own admin
	// TLS certificate ("" when the admin port is plain http). Optional.
	HubFingerprint func() string
	// PinFingerprint, when set and not empty, is the fingerprint the floating IP scripts pin instead of HubFingerprint (the
	// Dunree local CA's: it survives a renewal of the server certificate). The pinned client accepts either.
	PinFingerprint func() string
	// AdminPort returns the port of the admin page ("8000" or ":8000"), for the address in the backup script. Optional.
	AdminPort func() string
	// WebUITLSAuto reports whether this server's admin page uses -webui_tls auto (so it can use the Dunree local CA of
	// the primary). A follower that says no, and an older follower that says nothing, is not sent the CA. Optional.
	WebUITLSAuto func() bool
	// FleetPort returns the -fleet_port listener ("" when off), so a follower saved with it can be warned. Optional.
	FleetPort func() string
	// VIP carries the injectable pieces of the floating IP feature. The zero
	// value uses the real host.
	VIP VIPOptions
}

// Manager owns the cluster configuration and both roles of the sync.
type Manager struct {
	opt    Options
	health *HealthEndpoint

	vipStatus vip.Reader

	events *eventLog // node-local history, see events.go
	bg     context.CancelFunc
	bgDone chan struct{}
	// peerHeld remembers which VIP member held the address at the last look,
	// so only changes become events (vip_reset.go).
	peerObs     sync.Mutex
	peerHeld    map[string]bool
	lastApplied int // files of the last snapshot this follower applied (event text)

	mu          sync.RWMutex
	cfg         Config
	bootSecret  string //secret in effect when the process started (session keys)
	installKey  string //per-install secret (mod/installkey): session keys of a node that has no cluster secret
	bootShared  bool   //Config.SharedSSOSessions when the process started
	secretFlag  bool
	followerRun *followerRunner

	primary *primaryState
	status  followerStatus
	syncMu  sync.Mutex

	link  *linkState //automatic linking (autolink.go)
	hub   *Hub       //central management (role hub)
	creds nodeCreds  //node key of a fleet node (cached, lives in .cluster/fleet-node.json)
}

// NewManager loads conf/cluster.json (missing = standalone).
func NewManager(opt Options) (*Manager, error) {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Logf == nil {
		opt.Logf = func(string, ...any) {}
	}
	m := &Manager{opt: opt, health: NewHealthEndpoint(opt.Version)}
	m.health.SetExtra(m.healthVIPBlock)
	m.cfg = Config{Role: RoleStandalone}
	if b, err := os.ReadFile(m.configPath()); err == nil {
		if err := json.Unmarshal(b, &m.cfg); err != nil {
			return nil, fmt.Errorf("cluster.json is not valid: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if opt.FlagSecret != "" {
		m.cfg.Secret = opt.FlagSecret
		m.secretFlag = true
	}
	m.normalizeLocked()
	if m.cfg.Secret != "" {
		if err := ValidateSecret(m.cfg.Secret); err != nil {
			return nil, err
		}
	}
	if (m.cfg.Role == RolePrimary || m.cfg.Role == RoleFollower) && m.cfg.Secret == "" {
		opt.Logf("[cluster] role %s needs a cluster secret; running as standalone", m.cfg.Role)
		m.cfg.Role = RoleStandalone
	}
	m.bootSecret = m.cfg.Secret
	m.bootShared = m.cfg.SharedSSOSessions
	m.installKey = opt.InstallSecret
	if m.installKey == "" {
		if opt.ConfDir == "" {
			//No folder to keep it in (tests): random for this run, never derived from the node UUID
			m.installKey, _ = GenerateSecret()
		} else {
			m.installKey, _ = installkey.LoadOrCreate(opt.ConfDir, func(f string, a ...any) { opt.Logf("[cluster] "+f, a...) })
		}
	}
	if err := m.health.Configure(m.cfg.HealthAllow, m.cfg.HealthDisabled); err != nil {
		return nil, fmt.Errorf("cluster.json health allow list: %w", err)
	}
	m.primary = newPrimaryState(m)
	m.link = newLinkState()
	m.hub = newHub(m)
	if m.cfg.Role == RoleNode {
		if _, ok := m.loadCreds(); !ok {
			opt.Logf("[fleet] role node needs hub credentials (.cluster/fleet-node.json); running as standalone")
			m.cfg.Role = RoleStandalone
		}
	}
	m.loadStatus()
	m.events = newEventLog(m.eventsPath(), opt.Now, opt.Logf)
	m.bootGuard()
	return m, nil
}

func (m *Manager) configPath() string { return filepath.Join(m.opt.ConfDir, configFileName) }

func (m *Manager) normalizeLocked() {
	switch m.cfg.Role {
	case RolePrimary, RoleFollower, RoleHub, RoleNode:
	default:
		m.cfg.Role = RoleStandalone
	}
	if m.cfg.SyncIntervalSeconds == 0 {
		m.cfg.SyncIntervalSeconds = DefaultSyncInterval
	}
	if m.cfg.SyncIntervalSeconds < MinSyncInterval {
		m.cfg.SyncIntervalSeconds = MinSyncInterval
	}
	if m.cfg.SyncIntervalSeconds > MaxSyncInterval {
		m.cfg.SyncIntervalSeconds = MaxSyncInterval
	}
}

// Health returns the health endpoint shared by all proxy listeners.
func (m *Manager) Health() *HealthEndpoint { return m.health }

// Role returns the current role.
func (m *Manager) Role() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.Role
}

// Secret returns the configured cluster secret ("" if unset). Internal use.
func (m *Manager) secret() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.Secret
}

// KeyMaterial returns the key input for user facing session keys. With a cluster secret it is a key derived
// from that secret, identical on every node that shares it. Without one it is derived from the per-install
// secret (mod/installkey), never from nodeUUID: the UUID is not secret (X-Forwarded-Server, mDNS, signed-in
// users see it). nodeUUID is kept in the signature only for the callers. It uses the secret in effect at
// process start, as session stores are built once.
func (m *Manager) KeyMaterial(nodeUUID, purpose string) string {
	if m == nil {
		//No manager at all (never in production): a random key for this call site, not the UUID
		s, _ := GenerateSecret()
		return installkey.KeyMaterial(s, purpose)
	}
	if m.bootSecret != "" {
		return KeyMaterial(m.bootSecret, nodeUUID, purpose)
	}
	return installkey.KeyMaterial(m.installKey, purpose)
}

// InstallKeyFor returns a key for a purpose that is private to this node (derived from the per-install secret,
// whatever the cluster configuration is). Used where nodes must NOT share keys, for example the admin CSRF cookie.
func (m *Manager) InstallKeyFor(purpose string) string {
	if m == nil || m.installKey == "" {
		s, _ := GenerateSecret()
		return installkey.KeyMaterial(s, purpose)
	}
	return installkey.KeyMaterial(m.installKey, purpose)
}

// HasSharedSecret reports whether the keys of KeyMaterial come from a cluster secret shared by several nodes.
func (m *Manager) HasSharedSecret() bool { return m != nil && m.bootSecret != "" }

// SharedSSOSessionKey returns the key for signed SSO portal (ZorxAuth)
// sessions that every node of the cluster accepts. ok is false, and the
// sessions stay random ids kept per node, unless a cluster secret is set AND
// Config.SharedSSOSessions was switched on (both as of process start): signed
// sessions change what a logout reaches, so a secret alone does not enable them.
func (m *Manager) SharedSSOSessionKey(nodeUUID string) (key []byte, ok bool) {
	if m == nil || !m.bootShared || m.bootSecret == "" {
		return nil, false
	}
	return []byte(KeyMaterial(m.bootSecret, nodeUUID, PurposeZorxAuth)), true
}

// SharedSSOSessionsActive reports whether this process runs with signed SSO
// portal sessions.
func (m *Manager) SharedSSOSessionsActive() bool {
	_, ok := m.SharedSSOSessionKey("")
	return ok
}

// AllowLocalEdits reports -cluster_allow_local_edits.
func (m *Manager) AllowLocalEdits() bool { return m.opt.AllowLocalEdits }

func (m *Manager) saveLocked() error {
	cfg := m.cfg
	if m.secretFlag {
		cfg.Secret = "" //never persist a secret that only came from the command line
		if b, err := os.ReadFile(m.configPath()); err == nil {
			var old Config
			if json.Unmarshal(b, &old) == nil {
				cfg.Secret = old.Secret
			}
		}
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(m.opt.ConfDir, 0o755); err != nil {
		return err
	}
	tmp := m.configPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.configPath())
}

// ConfigUpdate carries changes from the UI. Nil/empty means unchanged except
// where noted.
type ConfigUpdate struct {
	Role                *string
	Secret              *string
	PrimaryURL          *string
	PrimaryFingerprint  *string
	SyncIntervalSeconds *int
	SyncCerts           *bool
	SyncSettings        *bool
	OwnWebUICA          *bool
	KeepLocalListener   *bool
	SharedSSOSessions   *bool
	HealthDisabled      *bool
	HealthAllow         *[]string
	// ClearSecret removes the cluster secret (only for a node that is not primary or follower).
	ClearSecret bool
}

// Update validates and applies a configuration change and (re)starts or
// stops the follower loop as needed.
func (m *Manager) Update(u ConfigUpdate) error {
	m.mu.Lock()
	next := m.cfg
	if u.Role != nil {
		next.Role = *u.Role
		switch next.Role {
		case RoleStandalone, RolePrimary, RoleFollower, RoleHub:
		case RoleNode:
			if m.creds.NodeKey == "" {
				m.mu.Unlock()
				return errors.New("a node joins a fleet with a join token (Fleet page); it cannot be switched on directly")
			}
		default:
			m.mu.Unlock()
			return errors.New("role must be standalone, primary, follower, hub or node")
		}
	}
	if u.Secret != nil {
		if m.secretFlag {
			m.mu.Unlock()
			return errors.New("the cluster secret is set by -cluster_secret and cannot be changed here")
		}
		if err := ValidateSecret(*u.Secret); err != nil {
			m.mu.Unlock()
			return err
		}
		next.Secret = *u.Secret
	}
	if u.ClearSecret {
		if m.secretFlag {
			m.mu.Unlock()
			return errors.New("the cluster secret is set by -cluster_secret and cannot be changed here")
		}
		next.Secret = ""
	}
	if u.PrimaryURL != nil {
		next.PrimaryURL = strings.TrimSpace(*u.PrimaryURL)
	}
	if u.PrimaryFingerprint != nil {
		fp := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(*u.PrimaryFingerprint), ":", ""))
		if fp != "" && (len(fp) != 64 || !isHex(fp)) {
			m.mu.Unlock()
			return errors.New("primary fingerprint must be a SHA-256 hex string (64 characters)")
		}
		next.PrimaryFingerprint = fp
	}
	if u.SyncIntervalSeconds != nil {
		next.SyncIntervalSeconds = *u.SyncIntervalSeconds
	}
	if u.SyncCerts != nil {
		next.SyncCerts = *u.SyncCerts
	}
	if u.OwnWebUICA != nil {
		next.OwnWebUICA = *u.OwnWebUICA
	}
	if u.SyncSettings != nil {
		next.SyncSettings = *u.SyncSettings
	}
	if u.KeepLocalListener != nil {
		next.KeepLocalListener = *u.KeepLocalListener
	}
	if u.SharedSSOSessions != nil {
		next.SharedSSOSessions = *u.SharedSSOSessions
	}
	if u.HealthDisabled != nil {
		next.HealthDisabled = *u.HealthDisabled
	}
	if u.HealthAllow != nil {
		next.HealthAllow = *u.HealthAllow
	}
	if (next.Role == RolePrimary || next.Role == RoleFollower) && next.Secret == "" {
		m.mu.Unlock()
		return errors.New("a cluster secret is required for the primary and follower roles")
	}
	if next.Role == RoleFollower || next.Role == RoleNode {
		if err := validatePrimaryURL(next.PrimaryURL); err != nil {
			m.mu.Unlock()
			return err
		}
	}
	if _, err := ParseAllowList(next.HealthAllow); err != nil {
		m.mu.Unlock()
		return fmt.Errorf("health allow list: %w", err)
	}
	if next.SharedSSOSessions && !m.cfg.SharedSSOSessions && next.Secret == "" {
		m.mu.Unlock()
		return errors.New("shared SSO portal sign-ins need a cluster secret; set one first")
	}
	prev := m.cfg
	m.cfg = next
	m.normalizeLocked()
	if err := m.saveLocked(); err != nil {
		m.cfg = prev
		m.mu.Unlock()
		return err
	}
	cfg := m.cfg
	m.mu.Unlock()

	m.health.Configure(cfg.HealthAllow, cfg.HealthDisabled)
	if prev.Role != cfg.Role {
		m.link.reset() //a join code and a first sync belong to one role
	}
	m.reconcileFollower()
	return nil
}

func isHex(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func validatePrimaryURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return errors.New("primary URL must look like https://host:8000 (no credentials)")
	}
	return nil
}

// Config returns a copy of the configuration with the secret removed.
func (m *Manager) Config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c := m.cfg
	c.Secret = ""
	if c.VIPLocal != nil {
		l := *c.VIPLocal
		c.VIPLocal = &l
	}
	return c
}

// SecretFingerprint is a short identifier safe to display.
func (m *Manager) SecretFingerprint() string { return Fingerprint(m.secret()) }

// RestartRequired is true when the secret changed since start, so session
// keys (CAPTCHA, sticky) still use the old input.
func (m *Manager) RestartRequired() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.Secret != m.bootSecret
}

// SharedSSORestartRequired is true when the shared SSO portal sessions switch
// changed since start: the session format is chosen once per process.
func (m *Manager) SharedSSORestartRequired() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.SharedSSOSessions != m.bootShared
}

// Start launches the follower loop if the role requires it.
func (m *Manager) Start() {
	m.reconcileFollower()
	m.startBackground()
}

// Stop halts background work.
func (m *Manager) Stop() {
	m.link.reset()
	m.link.syncWG.Wait() //the first sync after linking was cancelled by reset; wait until it is gone
	m.stopBackground()
	m.mu.Lock()
	r := m.followerRun
	m.followerRun = nil
	m.mu.Unlock()
	if r != nil {
		r.stop()
	}
}
