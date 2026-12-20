package cluster

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/TheTractorHacker/dunree/mod/cluster/vip"
)

// The Cluster / HA dashboard: one answer composed on the server, so the
// verdict logic is tested in Go and the page only renders it.
// GET /api/cluster/dashboard (admin). Text here is English; the page maps the
// level to its own translated headline and shows reason as sent.

// Verdict levels.
const (
	LevelOK        = "ok"
	LevelAttention = "attention"
	LevelProblem   = "problem"
	LevelOff       = "off"
	LevelUnknown   = "unknown"
)

// Fix actions the page knows how to perform.
const (
	FixSyncNow      = "sync_now"
	FixOpenVIP      = "open_vip"
	FixOpenSettings = "open_settings"
	FixOpenFleet    = "open_fleet"
	FixRetry        = "retry"
	FixNone         = "none"
)

// Verdict is the big card at the top.
type Verdict struct {
	Level     string `json:"level"`
	Title     string `json:"title"`
	Reason    string `json:"reason"`
	FixAction string `json:"fixAction"`
	FixLabel  string `json:"fixLabel,omitempty"`
	// AltAction is a second button, used by the "not set up" card.
	AltAction string `json:"altAction,omitempty"`
	AltLabel  string `json:"altLabel,omitempty"`
}

// DashNode is one server row.
type DashNode struct {
	Name           string `json:"name"`
	Address        string `json:"address,omitempty"`
	Self           bool   `json:"self,omitempty"`
	Role           string `json:"role"`              // primary, follower, standalone, member
	VIPRole        string `json:"vipRole,omitempty"` // main, backup (floating IP on)
	Health         string `json:"health"`            // healthy, down, unknown
	LastSeen       int64  `json:"lastSeen,omitempty"`
	Version        string `json:"version,omitempty"`
	VersionSkew    bool   `json:"versionSkew,omitempty"`
	Holds          bool   `json:"holds,omitempty"`
	AppliedVersion int64  `json:"appliedVersion,omitempty"`
	UpToDate       *bool  `json:"upToDate,omitempty"`
	// LastSync is when that follower last synced successfully (primary view).
	LastSync   int64 `json:"lastSync,omitempty"`
	SyncFailed bool  `json:"syncFailed,omitempty"`
	// Window is how many seconds of silence this follower may show before it
	// counts as not answering (three of its own sync intervals).
	Window int64 `json:"window,omitempty"`
	// ID tells servers with the same name apart.
	ID string `json:"id,omitempty"`
}

// DashLink is the follower's "nothing to set up" view: where it copies from and what is shared.
type DashLink struct {
	Primary     string     `json:"primary"`  //host of the main server
	ByScript    bool       `json:"byScript"` //linked by the floating IP script
	Interval    int        `json:"interval"`
	LastSync    int64      `json:"lastSync"`
	Items       []SyncItem `json:"items"`
	Differ      int        `json:"differ"`
	HasBackup   bool       `json:"hasBackup"`
	KeepsLocal  bool       `json:"keepsLocalListener,omitempty"`
	CertsShared bool       `json:"certsShared"`
}

// DashSync is the Sync tile.
type DashSync struct {
	Mode              string `json:"mode"`       // primary, follower, fleet, ""
	LastResult        string `json:"lastResult"` // applied, unchanged, error, ""
	LastAt            int64  `json:"lastAt"`
	LastAttempt       int64  `json:"lastAttempt,omitempty"`
	LastError         string `json:"lastError,omitempty"` // raw, for Show details
	FailText          string `json:"failText,omitempty"`  // plain reason
	Fix               string `json:"fix,omitempty"`       // the one thing to do
	AppliedVersion    int64  `json:"appliedVersion,omitempty"`
	CurrentVersion    int64  `json:"currentVersion,omitempty"`
	FollowersUpToDate int    `json:"followersUpToDate"`
	FollowersTotal    int    `json:"followersTotal"`
	Interval          int    `json:"interval,omitempty"`
	ManagedBy         string `json:"managedBy,omitempty"`
	// Items is the follower's table of what is shared with the main server (see DashLink).
	Items []SyncItem `json:"items,omitempty"`
}

// DashVIP is the Floating IP tile.
type DashVIP struct {
	State          string `json:"state"`
	VIP            string `json:"vip,omitempty"`
	Holder         string `json:"holder,omitempty"`
	HolderSince    int64  `json:"holderSince,omitempty"`
	Holders        int    `json:"holders"`
	NodesInstalled int    `json:"nodesInstalled"`
	NodesTotal     int    `json:"nodesTotal"`
	Pending        string `json:"pending,omitempty"` // name of a server that still needs the script
	Enabled        bool   `json:"enabled"`
	Known          bool   `json:"known"` // the status could be read
	// Unseen counts the other servers that were not read this time, so
	// "nobody holds it" cannot be told.
	Unseen int `json:"unseen,omitempty"`
	// Fallback explains what this server can tell about a floating IP whose settings are not saved here (the
	// installer's marker, keepalived and the link). FallbackLevel is ok, attention or unknown; "" = no fallback.
	Fallback      string `json:"fallback,omitempty"`
	FallbackLevel string `json:"fallbackLevel,omitempty"`
	FallbackFix   string `json:"fallbackFix,omitempty"`
	FallbackLabel string `json:"fallbackLabel,omitempty"`
}

// VerdictInput is everything ClusterVerdict decides from.
type VerdictInput struct {
	Role     string
	Now      int64
	Interval int
	Nodes    []DashNode
	Sync     DashSync
	VIP      DashVIP
	Fleet    VerdictFleet
}

// VerdictFleet is what the verdict needs to know about Fleet health.
type VerdictFleet struct {
	Rejected   bool     // this node: the hub did not accept it
	LastResult string   // this node: result of the last contact
	LastOK     int64    // this node: last good contact
	Silent     []string // hub: nodes that stopped reporting
}

// fleetLostAfter is how long a node may go without a good contact with its hub.
const fleetLostAfter = 900

// syncFailure turns a sync error into a plain reason and the one fix.
func syncFailure(raw string) (code, text, fix string) {
	switch {
	case strings.Contains(raw, "cannot reach primary"):
		return "unreachable", "could not reach the primary", "Check that the primary is running and that its address under Settings is right."
	case strings.Contains(raw, "not found at this address"):
		return "notfound", "the address does not lead to a main server", "Open Settings and check the address of the main server: it is the page you open in your browser, usually port 8000. It is not the Fleet port."
	case strings.Contains(raw, "rejected the request"):
		return "rejected", "the primary refused this server", "Check that both servers use the same cluster secret and that their clocks are within a minute."
	case strings.Contains(raw, "rate limited"):
		return "rate", "the primary asked this server to slow down", "Wait a minute, then press Sync now."
	case strings.Contains(raw, "stale snapshot"):
		return "stale", "the primary has older settings than this server", "If you rebuilt the primary, open Settings and press Force sync."
	case strings.Contains(raw, "prevented a clean start"):
		return "rolled_back", "the last update did not start cleanly and was rolled back", "Fix the setting on the primary. Dunree tries again when it changes."
	case strings.Contains(raw, "signature invalid") || strings.Contains(raw, "format not recognised"):
		return "secret", "the data from the primary could not be read", "Check that both servers use the same cluster secret."
	case strings.Contains(raw, "validation") || strings.Contains(raw, "apply failed") || strings.Contains(raw, "reload failed"):
		return "apply", "the update could not be applied, the old settings are still in use", "Open Show details and read the message."
	case strings.Contains(raw, "primary answered HTTP"):
		return "http", "the primary answered with an error", "Look at the log on the primary."
	}
	return "other", "something went wrong", "Press Sync now. If it keeps failing, open Show details."
}

// syncFixButton picks the button that matches the cause. Pressing Sync now
// only helps when the failure was a hiccup; the others need a setting changed
// or a look at the details.
func syncFixButton(code string) (action, label string) {
	switch code {
	case "unreachable", "rejected", "secret", "stale", "notfound":
		return FixOpenSettings, "Open Settings"
	case "rate", "other":
		return FixSyncNow, "Sync now"
	}
	return FixNone, ""
}

func agoWords(secs int64) string {
	switch {
	case secs < 90:
		return fmt.Sprintf("%d seconds", maxI64(secs, 0))
	case secs < 5400:
		return fmt.Sprintf("%d minutes", (secs+30)/60)
	case secs < 172800:
		return fmt.Sprintf("%d hours", (secs+1800)/3600)
	}
	return fmt.Sprintf("%d days", (secs+43200)/86400)
}

func maxI64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func levelRank(l string) int {
	switch l {
	case LevelProblem:
		return 4
	case LevelAttention:
		return 3
	case LevelUnknown:
		return 2
	}
	return 1
}

// ClusterVerdict is the pure decision behind the big card. It collects what
// is wrong, takes the most serious thing (first one on a tie) and offers one
// fix button for it.
func ClusterVerdict(in VerdictInput) Verdict {
	var found []Verdict
	add := func(level, reason, fix, label string) {
		found = append(found, Verdict{Level: level, Reason: reason, FixAction: fix, FixLabel: label})
	}
	fleet := in.Role == RoleHub || in.Role == RoleNode
	vipOn := in.VIP.Enabled && in.VIP.State != vip.FlowNotSetUp && in.VIP.State != vip.FlowElsewhere
	iv := int64(in.Interval)
	if iv <= 0 {
		iv = DefaultSyncInterval
	}
	window := 3 * iv

	// ---- floating IP ----
	if vipOn {
		switch {
		case !in.VIP.Known:
			add(LevelUnknown, "The floating IP status could not be read yet.", FixOpenVIP, "Open Floating IP")
		case in.VIP.Holders > 1:
			add(LevelProblem, fmt.Sprintf("Both servers hold the floating IP %s at the same time. Check that the servers can reach each other.", in.VIP.VIP), FixOpenVIP, "Open Floating IP")
		case in.VIP.NodesInstalled > 0 && in.VIP.Holders == 0 && in.VIP.Unseen > 0 && in.VIP.State != vip.FlowOff:
			add(LevelUnknown, fmt.Sprintf("Dunree cannot see whether the other server holds the floating IP %s, because it did not answer.", in.VIP.VIP), FixOpenVIP, "Open Floating IP")
		case in.VIP.NodesInstalled > 0 && in.VIP.Holders == 0 && in.VIP.State != vip.FlowOff:
			add(LevelProblem, fmt.Sprintf("Nobody holds the floating IP %s. Visitors who use it get no answer.", in.VIP.VIP), FixOpenVIP, "Open Floating IP")
		case in.VIP.State == vip.FlowMismatch:
			add(LevelAttention, "A server runs older floating IP settings than the ones saved.", FixOpenVIP, "Update that server")
		case in.VIP.NodesInstalled < in.VIP.NodesTotal || in.VIP.State == vip.FlowFirstPending ||
			in.VIP.State == vip.FlowOtherDoneThis || in.VIP.State == vip.FlowThisDoneOther:
			who := in.VIP.Pending
			if who == "" {
				who = "A server"
			}
			add(LevelAttention, who+" still needs the floating IP turned on.", FixOpenVIP, "Continue setup")
		}
	}

	if in.VIP.State == vip.FlowElsewhere {
		switch in.VIP.FallbackLevel {
		case "":
			add(LevelUnknown, "This server runs a floating IP, but its settings are not saved here, so Dunree cannot tell how it is doing.", FixOpenVIP, "Open Floating IP")
		case LevelOK:
		default:
			add(in.VIP.FallbackLevel, in.VIP.Fallback, in.VIP.FallbackFix, in.VIP.FallbackLabel)
		}
	}

	// ---- servers ----
	for _, n := range in.Nodes {
		if n.Self || (in.Sync.Mode == "follower" && n.Role == RolePrimary) {
			continue // the primary's absence is the sync failure below, said once
		}
		switch {
		case n.Health == "down":
			add(LevelAttention, n.Name+" is not answering.", FixNone, "")
		case n.VersionSkew:
			add(LevelAttention, fmt.Sprintf("%s runs another Dunree version (%s).", n.Name, n.Version), FixNone, "")
		}
	}

	// ---- sync ----
	switch in.Sync.Mode {
	case "follower":
		s := in.Sync
		switch {
		case s.LastResult == "error":
			code, text, fix := syncFailure(s.LastError)
			act, label := syncFixButton(code)
			add(LevelAttention, "Sync failed: "+text+". "+fix, act, label)
		case s.LastAt > 0 && in.Now-s.LastAt > window:
			add(LevelAttention, "This server has not synced for "+agoWords(in.Now-s.LastAt)+".", FixSyncNow, "Sync now")
		case s.LastAt == 0 && s.LastAttempt == 0:
			add(LevelUnknown, "This server has not talked to the primary yet.", FixSyncNow, "Sync now")
		}
	case "primary":
		for _, n := range in.Nodes {
			if n.Self || n.Role != RoleFollower || n.Health == "down" {
				continue
			}
			w := window
			if n.Window > 0 {
				w = n.Window
			}
			switch {
			case n.SyncFailed:
				add(LevelAttention, n.Name+" could not sync.", FixOpenSettings, "Open followers")
			case n.LastSync > 0 && in.Now-n.LastSync > w:
				add(LevelAttention, n.Name+" has not synced for "+agoWords(in.Now-n.LastSync)+".", FixOpenSettings, "Open followers")
			}
		}
	}

	// ---- fleet ----
	switch in.Role {
	case RoleNode:
		switch {
		case in.Fleet.Rejected:
			add(LevelAttention, "The hub did not accept this server. Open Fleet to see why.", FixOpenFleet, "Open Fleet")
		case in.Fleet.LastResult == "error":
			add(LevelAttention, "This server could not sync with the hub. Open Fleet to see why.", FixOpenFleet, "Open Fleet")
		case in.Fleet.LastOK > 0 && in.Now-in.Fleet.LastOK > fleetLostAfter:
			add(LevelAttention, "This server lost contact with the hub "+agoWords(in.Now-in.Fleet.LastOK)+" ago.", FixOpenFleet, "Open Fleet")
		}
	case RoleHub:
		for _, name := range in.Fleet.Silent {
			add(LevelAttention, name+" stopped reporting to the hub.", FixOpenFleet, "Open Fleet")
		}
	}

	// ---- nothing configured ----
	standalone := in.Role == RoleStandalone || in.Role == ""
	if len(found) == 0 && standalone && !vipOn && in.VIP.State != vip.FlowOff {
		return Verdict{Level: LevelOff, Title: "Not set up",
			Reason:    "Each server runs on its own. Set up a cluster or a floating IP.",
			FixAction: FixOpenSettings, FixLabel: "Set up a cluster", AltAction: FixOpenVIP, AltLabel: "Set up a floating IP"}
	}
	if len(found) == 0 && fleet && !vipOn {
		return Verdict{Level: LevelOff, Title: "Managed by Fleet",
			Reason:    "This server is managed by Fleet, which has its own page. Only the floating IP is set up here.",
			FixAction: FixOpenFleet, FixLabel: "Open Fleet"}
	}

	if len(found) == 0 {
		return Verdict{Level: LevelOK, Title: "Everything is working", Reason: okReason(in), FixAction: FixNone}
	}
	best := found[0]
	for _, f := range found[1:] {
		if levelRank(f.Level) > levelRank(best.Level) {
			best = f
		}
	}
	switch best.Level {
	case LevelProblem:
		best.Title = "Visitors may not be reaching your site"
	case LevelAttention:
		best.Title = "Working, but one thing needs you"
		if n := len(found); n > 1 {
			best.Reason += fmt.Sprintf(" (%d more thing%s to check.)", n-1, map[bool]string{true: "s", false: ""}[n > 2])
		}
	default:
		best.Title = "Could not check just now"
		if best.FixAction == "" || best.FixAction == FixNone {
			best.FixAction, best.FixLabel = FixRetry, "Try again"
		}
	}
	return best
}

func okReason(in VerdictInput) string {
	var parts []string
	servers := 0
	for _, n := range in.Nodes {
		if n.Health == "healthy" {
			servers++
		}
	}
	switch {
	case in.Sync.Mode == "follower":
		parts = append(parts, "Shared settings are up to date.")
	case in.Sync.Mode == "primary" && in.Sync.FollowersTotal > 0:
		parts = append(parts, fmt.Sprintf("All %d followers are up to date.", in.Sync.FollowersTotal))
	case servers > 1:
		parts = append(parts, fmt.Sprintf("All %d servers are healthy.", servers))
	}
	if in.VIP.Holder != "" && in.VIP.VIP != "" {
		parts = append(parts, fmt.Sprintf("%s answers on %s.", in.VIP.Holder, in.VIP.VIP))
	}
	if len(parts) == 0 {
		return "Nothing needs your attention."
	}
	return strings.Join(parts, " ")
}

// ---- response assembly ----

// vipFlowInput maps the node cards to the flow's inputs.
func (m *Manager) vipFlowInput(s *vip.Shared, exists bool, nodes []vipNode, st vip.Status, drafting bool) vip.FlowInput {
	in := vip.FlowInput{SharedExists: exists, Enabled: exists && s.Enabled, Drafting: drafting, SelfIdx: -1,
		MarkerHere: st.Installed, KeepalivedUp: st.KeepalivedUp == vip.Yes, Editable: m.vipSharedEditable()}
	for i, n := range nodes {
		in.Nodes = append(in.Nodes, vip.FlowNode{Label: n.Label, Installed: n.Installed, SettingsMatch: n.SettingsMatch,
			Reachable: n.Reachable, Held: n.Held, Stopped: n.Keepalived == string(vip.No) && n.Installed})
		if n.Self {
			in.SelfIdx = i
		}
	}
	return in
}

// vipHolderSince is when the last "took over" event of this node happened,
// 0 when it was not seen or it gave the address up since.
func (m *Manager) vipHolderSince(node string) int64 {
	e, ok := m.events.lastForNode(node, "vip.took", "vip.gave")
	if ok && e.Kind == "vip.took" {
		return e.At
	}
	return 0
}

// Dashboard is the response of GET /api/cluster/dashboard.
type Dashboard struct {
	Verdict Verdict    `json:"verdict"`
	Role    string     `json:"role"`
	Self    DashSelf   `json:"self"`
	Nodes   []DashNode `json:"nodes"`
	Sync    DashSync   `json:"sync"`
	Link    *DashLink  `json:"link,omitempty"`
	VIP     DashVIP    `json:"vip"`
	Flow    *vip.Flow  `json:"flow,omitempty"`
	Events  []Event    `json:"events"`
	More    bool       `json:"moreEvents"`
	Now     int64      `json:"now"`
	Version string     `json:"version"`
	// Details are the raw facts for "Show details".
	Details []string `json:"details"`
	Fleet   *struct {
		Host     string `json:"host,omitempty"`
		LastOK   int64  `json:"lastOk,omitempty"`
		Rejected bool   `json:"rejected,omitempty"`
	} `json:"fleet,omitempty"`
}

// DashSelf names this server.
type DashSelf struct {
	Name    string `json:"name"`
	Address string `json:"address,omitempty"`
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.Trim(u.Hostname(), "[]")
}

// BuildDashboard collects the facts and runs the verdict.
func (m *Manager) BuildDashboard() Dashboard {
	cfg := m.Config()
	now := m.opt.Now().Unix()
	iv := cfg.SyncIntervalSeconds
	if iv <= 0 {
		iv = DefaultSyncInterval
	}
	window := int64(3 * iv) // this server's own sync interval (the follower view)
	d := Dashboard{Role: cfg.Role, Now: now, Version: m.opt.Version, Nodes: []DashNode{}, Details: []string{}}
	d.Self.Name = m.opt.NodeName

	// ---- floating IP ----
	s, exists, lerr := m.LoadVIPShared()
	l := m.VIPLocal()
	env := m.vipEnv()
	var vnodes []vipNode
	var st vip.Status
	if lerr == nil || !exists {
		st = m.vipStatus.Get(func() vip.Status { return vip.ReadStatus(&s, &l, m.vipLister(), m.vipPaths(), env) })
		if exists && s.VIP != "" && len(s.Members) > 0 {
			vnodes = m.vipNodes(&s, &l, env, st)
			m.observePeersFrom(&s, vnodes)
		}
	}
	flow := vip.FlowState(m.vipFlowInput(&s, exists, vnodes, st, false))
	d.Flow = &flow
	d.VIP = DashVIP{State: flow.State, Enabled: exists && s.Enabled, Known: lerr == nil && st.Error == "", NodesTotal: len(vnodes)}
	if exists {
		d.VIP.VIP = s.VIP
	} else if mk, ok := vip.ReadMarker(m.vipPaths().MarkerFile); ok {
		d.VIP.VIP = mk.VIP
	}
	for _, n := range vnodes {
		if n.Installed {
			d.VIP.NodesInstalled++
		} else if d.VIP.Pending == "" {
			d.VIP.Pending = n.Label
		}
		if n.Held && n.Reachable {
			d.VIP.Holders++
			d.VIP.Holder = n.Label
		}
		if !n.Reachable {
			d.VIP.Unseen++
		}
	}
	if d.VIP.Holder != "" {
		d.VIP.HolderSince = m.vipHolderSince(d.VIP.Holder)
	}
	if flow.State == vip.FlowElsewhere {
		m.vipFallback(&d, cfg, st)
	}

	// ---- servers ----
	byAddr := map[string]int{}
	addNode := func(n DashNode) {
		if n.Address != "" {
			byAddr[n.Address] = len(d.Nodes)
		}
		d.Nodes = append(d.Nodes, n)
	}
	self := DashNode{Name: m.opt.NodeName, Self: true, Role: cfg.Role, Health: "healthy", LastSeen: now, Version: m.opt.Version}
	if self.Role == "" {
		self.Role = RoleStandalone
	}
	for _, vn := range vnodes {
		if vn.Self {
			self.Address, self.Holds = vn.Address, vn.Held
			if vn.Label != "" && m.opt.NodeName == "" {
				self.Name = vn.Label
			}
		}
	}
	d.Self.Address = self.Address
	addNode(self)

	var fleetIn VerdictFleet
	d.Sync = DashSync{Mode: "", Interval: iv}
	switch cfg.Role {
	case RolePrimary:
		d.Sync.Mode = "primary"
		cur, _ := m.CurrentSnapshotVersion()
		d.Sync.CurrentVersion = cur
		allNodes := m.Nodes()
		for _, n := range allNodes {
			window := nodeWindow(n, iv)
			dn := DashNode{ID: n.ID, Window: window, Name: nodeLabel(n, allNodes), Address: n.Addr, Role: RoleFollower, LastSeen: n.LastSeen, Version: n.Version, AppliedVersion: n.AppliedVersion, LastSync: n.LastSyncAt, SyncFailed: n.LastError != ""}
			switch {
			case n.LastSeen == 0:
				dn.Health = "unknown"
			case now-n.LastSeen <= window:
				dn.Health = "healthy"
			default:
				dn.Health = "down"
			}
			up := cur > 0 && n.AppliedVersion == cur
			dn.UpToDate = &up
			dn.VersionSkew = n.Version != "" && n.Version != m.opt.Version
			d.Sync.FollowersTotal++
			if up {
				d.Sync.FollowersUpToDate++
			}
			addNode(dn)
		}
		d.Sync.Items = m.primaryItems(d.Sync.FollowersTotal, d.Sync.FollowersUpToDate)
	case RoleFollower:
		d.Sync.Mode = "follower"
		fs := m.Status()
		d.Sync.LastResult, d.Sync.LastAt, d.Sync.LastAttempt = fs.LastResult, fs.LastSuccessAt, fs.LastAttemptAt
		d.Sync.AppliedVersion = fs.AppliedVersion
		if fs.LastResult == "error" {
			d.Sync.LastError = fs.LastError
			_, d.Sync.FailText, d.Sync.Fix = syncFailure(fs.LastError)
		}
		items := m.SyncItems()
		d.Sync.Items = items
		lk := &DashLink{Primary: hostOf(cfg.PrimaryURL), ByScript: m.loadSaved().JoinedAt > 0, Interval: iv, LastSync: fs.LastSuccessAt,
			Items: items, HasBackup: m.BackupInfo().Exists, KeepsLocal: cfg.KeepLocalListener}
		for _, it := range items {
			if it.State == ItemDiffer {
				lk.Differ++
			}
			if it.ID == "certs" && it.State != ItemNotSent && it.State != ItemWaiting {
				lk.CertsShared = true
			}
		}
		d.Link = lk
		pn := DashNode{Name: "Primary", Address: hostOf(cfg.PrimaryURL), Role: RolePrimary, LastSeen: fs.LastSuccessAt}
		switch {
		case fs.LastSuccessAt == 0 && fs.LastAttemptAt == 0:
			pn.Health = "unknown"
		case fs.LastResult == "error" && strings.Contains(fs.LastError, "cannot reach primary"):
			pn.Health = "down"
		case fs.LastSuccessAt > 0 && now-fs.LastSuccessAt <= window:
			pn.Health = "healthy"
		case fs.LastSuccessAt == 0:
			pn.Health = "unknown"
		default:
			pn.Health = "down"
		}
		addNode(pn)
	case RoleHub, RoleNode:
		d.Sync.Mode = "fleet"
		fi := m.FleetInfo()
		d.Sync.ManagedBy = fi.HubHost
		if cfg.Role == RoleHub {
			d.Sync.ManagedBy = "this server"
		}
		d.Fleet = &struct {
			Host     string `json:"host,omitempty"`
			LastOK   int64  `json:"lastOk,omitempty"`
			Rejected bool   `json:"rejected,omitempty"`
		}{fi.HubHost, fi.LastOK, fi.HubRejected}
		fleetIn.Rejected, fleetIn.LastResult, fleetIn.LastOK = fi.HubRejected, fi.LastResult, fi.LastOK
		if cfg.Role == RoleHub {
			fleetIn.Silent = m.hub.silentNodes()
		}
	}

	// floating IP members that are not followers or the primary
	for _, vn := range vnodes {
		if vn.Self {
			continue
		}
		role := "member"
		if i, ok := byAddr[vn.Address]; ok {
			d.Nodes[i].Holds = vn.Held
			if vn.Version != "" && d.Nodes[i].Version == "" {
				d.Nodes[i].Version = vn.Version
				d.Nodes[i].VersionSkew = vn.Version != m.opt.Version
			}
			if d.Nodes[i].Health == "unknown" && vn.Reachable {
				d.Nodes[i].Health = "healthy"
			}
			continue
		}
		dn := DashNode{Name: vn.Label, Address: vn.Address, Role: role, Holds: vn.Held, Version: vn.Version, Health: "unknown"}
		if vn.Reachable {
			dn.Health = "healthy"
			dn.LastSeen = now
		} else {
			dn.Health = "down"
		}
		dn.VersionSkew = vn.Version != "" && vn.Version != m.opt.Version
		addNode(dn)
	}
	if exists && len(s.Members) > 0 {
		for i := range d.Nodes {
			if i2, ok := byAddr[d.Nodes[i].Address]; ok && i2 == i && d.Nodes[i].Address != "" {
				if s.Main == d.Nodes[i].Address {
					d.Nodes[i].VIPRole = "main"
				} else {
					for _, mm := range s.Members {
						if mm.Address == d.Nodes[i].Address {
							d.Nodes[i].VIPRole = "backup"
						}
					}
				}
			}
		}
	}
	sort.SliceStable(d.Nodes, func(i, j int) bool { return d.Nodes[i].Self && !d.Nodes[j].Self })

	d.Verdict = ClusterVerdict(VerdictInput{Role: cfg.Role, Now: now, Interval: iv, Nodes: d.Nodes, Sync: d.Sync, VIP: d.VIP, Fleet: fleetIn})
	d.Events, d.More = m.events.list(10, 0)

	d.Details = append(d.Details, "Dunree version "+m.opt.Version, "Role "+cfg.Role, "Sync interval "+strconv.Itoa(iv)+" s")
	if d.Sync.AppliedVersion > 0 {
		d.Details = append(d.Details, "Applied snapshot version "+strconv.FormatInt(d.Sync.AppliedVersion, 10))
	}
	if d.Sync.CurrentVersion > 0 {
		d.Details = append(d.Details, "Current snapshot version "+strconv.FormatInt(d.Sync.CurrentVersion, 10))
	}
	if d.Sync.LastError != "" {
		d.Details = append(d.Details, "Last sync error: "+d.Sync.LastError)
	}
	for _, n := range d.Nodes {
		line := n.Name + ": " + n.Health
		if n.Version != "" {
			line += ", version " + n.Version
		}
		if n.AppliedVersion > 0 {
			line += ", applied " + strconv.FormatInt(n.AppliedVersion, 10)
		}
		d.Details = append(d.Details, line)
	}
	if d.VIP.VIP != "" {
		d.Details = append(d.Details, "Floating IP "+d.VIP.VIP+", state "+d.VIP.State)
	}
	return d
}

// observePeersFrom feeds the holder flags of a fresh node list to the peer
// watcher, so a failover seen only while this page is open is recorded too.
func (m *Manager) observePeersFrom(s *vip.Shared, nodes []vipNode) {
	for _, n := range nodes {
		if n.Self || !n.Reachable || n.State == vip.NodeUnknown {
			continue
		}
		m.notePeerHeld(n.Label, n.Address, n.Held, s.VIP)
	}
}

// HandleDashboard: GET /api/cluster/dashboard
func (m *Manager) HandleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, "GET required")
		return
	}
	writeJSON(w, m.BuildDashboard())
}

// HandleEvents: GET /api/cluster/events?limit=50&before=<unix>
func (m *Manager) HandleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, "GET required")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	if limit > 100 {
		limit = 100
	}
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	beforeSeq, _ := strconv.ParseInt(r.URL.Query().Get("beforeSeq"), 10, 64)
	evs, more := m.events.listSeq(limit, before, beforeSeq)
	writeJSON(w, map[string]any{"events": evs, "more": more})
}

// vipFallbackFacts is what a server can tell about a floating IP that it runs
// but holds no saved settings for: the installer's marker, whether keepalived
// runs, whether the address is on this server and how the link stands. Nothing
// here ends in "cannot tell" unless keepalived itself cannot be read.
type vipFallbackFacts struct {
	Level string `json:"level"` //ok, attention, unknown
	Word  string `json:"word"`  //two or three words for a badge
	Text  string `json:"text"`
	Fix   string `json:"fix,omitempty"`
	Label string `json:"label,omitempty"`
	Held  bool   `json:"held"`
	VIP   string `json:"vip,omitempty"`
}

func (m *Manager) vipFallbackFor(cfg Config, st vip.Status) vipFallbackFacts {
	mk, hasMk := vip.ReadMarker(m.vipPaths().MarkerFile)
	f := vipFallbackFacts{VIP: mk.VIP}
	if ifs, err := m.vipLister().Interfaces(); err == nil && f.VIP != "" {
		for _, in := range ifs {
			for _, a := range in.Addrs {
				if a.Addr().String() == f.VIP {
					f.Held = true
				}
			}
		}
	}
	where := f.VIP
	if where == "" {
		where = "the floating IP"
	}
	linked := cfg.Role == RoleFollower || cfg.Role == RolePrimary
	set := func(level, word, text, fix, label string) {
		f.Level, f.Word, f.Text, f.Fix, f.Label = level, word, text, fix, label
	}
	switch {
	case st.KeepalivedUp == vip.No:
		set(LevelAttention, "Floating IP service stopped", "keepalived is stopped on this server, so it cannot take over "+where+" if the other server fails.", FixOpenVIP, "Open Floating IP")
	case st.KeepalivedUp != vip.Yes:
		set(LevelUnknown, "Could not read it", "Dunree could not read this server's floating IP just now. Try again.", FixRetry, "Try again")
	case f.Held:
		set(LevelOK, "This server answers", "This server holds "+where+" right now.", FixNone, "")
	case cfg.Role == RoleFollower && cfg.PrimaryURL != "":
		set(LevelOK, "Stands by", "keepalived runs here and stands ready to take over "+where+". It follows the main server.", FixNone, "")
	case cfg.Role == RolePrimary:
		set(LevelOK, "Stands by", "keepalived runs here and stands by: the other server answers on "+where+" right now.", FixNone, "")
	case hasMk && mk.Linked == "none" || !linked:
		set(LevelAttention, "Servers are not linked", "keepalived runs here, but this server and the other one are not linked, so Dunree here cannot see how the other one is doing.", FixOpenSettings, "Set up a cluster")
	default:
		set(LevelOK, "Stands by", "keepalived runs here and stands by.", FixNone, "")
	}
	return f
}

// vipFallback puts the facts into the Dashboard.
func (m *Manager) vipFallback(d *Dashboard, cfg Config, st vip.Status) {
	f := m.vipFallbackFor(cfg, st)
	d.VIP.Known = true
	d.VIP.FallbackLevel, d.VIP.Fallback, d.VIP.FallbackFix, d.VIP.FallbackLabel = f.Level, f.Text, f.Fix, f.Label
	if f.VIP != "" && d.VIP.VIP == "" {
		d.VIP.VIP = f.VIP
	}
	if f.Held && f.Level == LevelOK {
		d.VIP.Holders, d.VIP.Holder = 1, d.Self.Name
		if d.VIP.Holder == "" {
			d.VIP.Holder = "This server"
		}
		d.VIP.HolderSince = m.vipHolderSince(d.VIP.Holder)
	}
}
