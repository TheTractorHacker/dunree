package cluster

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/TheTractorHacker/dunree/mod/cluster/vip"
)

// Cancel setup and Start over (docs/cluster/vip-plan.md, "Leaving the setup"),
// and the background loop that records failovers and silent nodes. Dunree
// changes no host: both actions only delete Dunree's own settings.

// VIPRouteReset is POST /api/cluster/vip/reset.
const VIPRouteReset = "/api/cluster/vip/reset"

// RouteDashboard and RouteEvents are the dashboard APIs (admin only; also on
// the viewer deny list because they carry addresses).
const (
	RouteDashboard = "/api/cluster/dashboard"
	RouteEvents    = "/api/cluster/events"
)

// writeErrFix answers {error, fix}: what went wrong and the one thing to do.
func writeErrFix(w http.ResponseWriter, code int, msg, fix string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg, "fix": fix})
}

// anyServerInstalled reports whether this server or any member reports the
// installer's files.
func (m *Manager) anyServerInstalled(s *vip.Shared, exists bool) bool {
	st := m.vipStatus.Get(func() vip.Status {
		l := m.VIPLocal()
		return vip.ReadStatus(s, &l, m.vipLister(), m.vipPaths(), m.vipEnv())
	})
	if st.Installed || st.InstalledFinger != "" {
		return true
	}
	if exists && s.VIP != "" && len(s.Members) > 0 {
		l := m.VIPLocal()
		for _, n := range m.vipNodes(s, &l, m.vipEnv(), st) {
			if n.Installed {
				return true
			}
		}
	}
	return false
}

// HandleVIPReset: POST /api/cluster/vip/reset  mode=cancel|startover [confirm=1]
func (m *Manager) HandleVIPReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeErrFix(w, http.StatusMethodNotAllowed, "POST required", "Use the buttons on the Floating IP page.")
		return
	}
	if !m.vipSharedEditable() {
		writeErrFix(w, http.StatusForbidden, "These settings are managed by the primary server.", "Start over on the primary server.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, vipMaxForm)
	if err := r.ParseForm(); err != nil {
		writeErrFix(w, http.StatusBadRequest, "The request is too large or malformed.", "Reload the page and try again.")
		return
	}
	mode := r.PostForm.Get("mode")
	s, exists, err := m.LoadVIPShared()
	if err != nil && exists {
		// damaged settings must still be removable
		s, err = vip.Defaults(m.secret() != ""), nil
	}
	if (mode == "cancel" || mode == "startover") && !exists {
		// Nothing saved: no tombstone, no event, no audit line. A double
		// click or a repeated request must not fill the history.
		if mode == "startover" {
			if c := r.PostForm.Get("confirm"); c != "1" && c != "true" {
				writeErrFix(w, http.StatusBadRequest, "Starting over needs a confirmation.", "Press the red button in the confirmation window.")
				return
			}
			if err := m.ClearVIPLocal(); err != nil {
				writeErrFix(w, http.StatusInternalServerError, "This server's own values could not be cleared.", "Check that Dunree may write to its conf folder, then try again.")
				return
			}
			m.vipPeerForget()
			m.vipStatus.Invalidate()
		}
		writeJSON(w, map[string]any{"ok": true, "mode": mode, "removed": false})
		return
	}
	switch mode {
	case "cancel":
		if exists && m.anyServerInstalled(&s, exists) {
			writeErrFix(w, http.StatusConflict, "A server already runs the floating IP script, so this is not a plain cancel.", "Use Start over, or turn it off on that server first.")
			return
		}
		if exists {
			if err := m.DeleteVIPShared(); err != nil {
				m.opt.Logf("[cluster] floating IP cancel failed: %v", err)
				writeErrFix(w, http.StatusInternalServerError, "The settings could not be deleted.", "Check that Dunree may write to its conf folder, then try again.")
				return
			}
		}
		m.vipAudit(r, "cluster.vip.reset", map[string]string{"mode": "cancel"})
		m.Emit("vip.reset", SevInfo, "", "Floating IP setup cancelled")
	case "startover":
		if c := r.PostForm.Get("confirm"); c != "1" && c != "true" {
			writeErrFix(w, http.StatusBadRequest, "Starting over needs a confirmation.", "Press the red button in the confirmation window.")
			return
		}
		if err := m.DeleteVIPShared(); err != nil {
			m.opt.Logf("[cluster] floating IP start over failed: %v", err)
			writeErrFix(w, http.StatusInternalServerError, "The settings could not be deleted.", "Check that Dunree may write to its conf folder, then try again.")
			return
		}
		if err := m.ClearVIPLocal(); err != nil {
			writeErrFix(w, http.StatusInternalServerError, "This server's own values could not be cleared.", "Check that Dunree may write to its conf folder, then try again.")
			return
		}
		m.vipAudit(r, "cluster.vip.reset", map[string]string{"mode": "startover", "members": strconv.Itoa(len(s.Members))})
		m.Emit("vip.reset", SevInfo, "", "Floating IP settings deleted (started over)")
	default:
		writeErrFix(w, http.StatusBadRequest, "Unknown action.", "Reload the page and try again.")
		return
	}
	m.vipPeerForget()
	m.vipStatus.Invalidate()
	writeJSON(w, map[string]any{"ok": true, "mode": mode, "removed": exists})
}

func (m *Manager) vipPeerForget() {
	m.peerObs.Lock()
	m.peerHeld = nil
	m.peerObs.Unlock()
}

// ---- background: flush, floating IP edges, silent nodes ----

func (m *Manager) startBackground() {
	m.mu.Lock()
	if m.bg != nil {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.bg, m.bgDone = cancel, make(chan struct{})
	done := m.bgDone
	m.mu.Unlock()
	go func() {
		defer close(done)
		flush := time.NewTicker(eventFlushGap)
		vipT := time.NewTicker(5 * time.Second)
		node := time.NewTicker(30 * time.Second)
		link := time.NewTicker(linkPollEvery)
		defer link.Stop()
		m.EnsureAutolinkDir()
		m.AutolinkTick() //requests left while Dunree was not running
		defer flush.Stop()
		defer vipT.Stop()
		defer node.Stop()
		w := &vipWatcher{}
		for {
			select {
			case <-ctx.Done():
				m.events.flush()
				return
			case <-flush.C:
				m.events.flush()
			case <-vipT.C:
				m.vipWatchTick(w)
			case <-link.C:
				m.AutolinkTick()
			case <-node.C:
				m.nodeWatchTick()
			}
		}
	}()
}

func (m *Manager) stopBackground() {
	m.mu.Lock()
	cancel, done := m.bg, m.bgDone
	m.bg, m.bgDone = nil, nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
	m.events.flush()
}

// vipWatcher holds what the last look saw. The first look after a start (or
// after the feature was switched on) is the baseline and records nothing.
type vipWatcher struct {
	primed bool
	held   bool
	ka     vip.Tri
}

// vipWatchTick looks at this server once. Only edges become events.
func (m *Manager) vipWatchTick(w *vipWatcher) {
	s, exists, err := m.LoadVIPShared()
	if err != nil || !exists || !s.Enabled || s.VIP == "" {
		w.primed = false
		return
	}
	l := m.VIPLocal()
	env := m.vipEnv()
	st := m.vipStatus.Get(func() vip.Status { return vip.ReadStatus(&s, &l, m.vipLister(), m.vipPaths(), env) })
	name := m.opt.NodeName
	if st.MemberLabel != "" {
		name = st.MemberLabel
	}
	if !w.primed {
		w.primed, w.held, w.ka = true, st.Held, st.KeepalivedUp
	} else {
		if st.Held != w.held {
			if st.Held {
				m.Emit("vip.took", SevInfo, name, name+" took over the floating IP "+s.VIP)
			} else {
				m.Emit("vip.gave", SevWarn, name, name+" gave up the floating IP "+s.VIP)
			}
			w.held = st.Held
		}
		if st.KeepalivedUp != w.ka {
			switch {
			case w.ka == vip.Yes && st.KeepalivedUp == vip.No:
				m.Emit("vip.keepalived", SevWarn, name, "keepalived stopped on "+name)
			case w.ka == vip.No && st.KeepalivedUp == vip.Yes:
				m.Emit("vip.keepalived", SevInfo, name, "keepalived is running again on "+name)
			}
			w.ka = st.KeepalivedUp
		}
	}
	if len(s.Members) > 1 {
		m.observePeers(&s, &l, env, st)
	}
}

// observePeers turns a change of "who holds the floating IP" on the OTHER
// members into events. Their own Dunree cannot tell this server's log.
func (m *Manager) observePeers(s *vip.Shared, l *vip.Local, env *vip.Env, st vip.Status) {
	for _, n := range m.vipNodes(s, l, env, st) {
		if n.Self || !n.Reachable || n.State == vip.NodeUnknown {
			continue
		}
		m.notePeerHeld(n.Label, n.Address, n.Held, s.VIP)
	}
}

func (m *Manager) notePeerHeld(label, addr string, held bool, vipAddr string) {
	m.peerObs.Lock()
	if m.peerHeld == nil {
		m.peerHeld = map[string]bool{}
	}
	prev, known := m.peerHeld[addr]
	m.peerHeld[addr] = held
	m.peerObs.Unlock()
	if !known || prev == held {
		return
	}
	if held {
		m.Emit("vip.took", SevInfo, label, label+" now holds the floating IP "+vipAddr)
	} else {
		m.Emit("vip.gave", SevWarn, label, label+" gave up the floating IP "+vipAddr)
	}
}

// nodeWatchTick (primary): a follower that has not reported within three
// sync intervals "stopped answering".
func (m *Manager) nodeWatchTick() {
	if m.Role() != RolePrimary {
		return
	}
	iv := m.Config().SyncIntervalSeconds
	if iv <= 0 {
		iv = DefaultSyncInterval
	}
	now := m.opt.Now().Unix()
	nodes := m.Nodes()
	for _, n := range nodes {
		name := nodeLabel(n, nodes)
		if n.LastSeen == 0 || now-n.LastSeen <= nodeWindow(n, iv) {
			continue
		}
		if last, ok := m.events.lastForNode(n.ID, "node.joined", "node.down", "node.up"); !ok || last.Kind != "node.down" {
			m.EmitNode("node.down", SevWarn, n.ID, name, name+" stopped answering")
		}
	}
}

// noteNodeBeat is called for every heartbeat of a follower. Events are keyed
// by the node ID: the default name is the same on every fresh install.
func (m *Manager) noteNodeBeat(id, name string) {
	if id == "" {
		return
	}
	last, ok := m.events.lastForNode(id, "node.joined", "node.down", "node.up")
	switch {
	case !ok:
		m.EmitNode("node.joined", SevInfo, id, name, name+" joined the cluster")
	case last.Kind == "node.down":
		m.EmitNode("node.up", SevInfo, id, name, name+" came back")
	}
}

func nodeDisplay(n NodeInfo) string {
	if n.Name != "" {
		return n.Name
	}
	return n.ID
}

// nodeLabel is the name shown for a follower: its own name, with a short ID
// suffix when another follower has the same name.
func nodeLabel(n NodeInfo, all []NodeInfo) string {
	name := nodeDisplay(n)
	for _, o := range all {
		if o.ID != n.ID && nodeDisplay(o) == name {
			id := n.ID
			if len(id) > 6 {
				id = id[:6]
			}
			return name + " (" + id + ")"
		}
	}
	return name
}

// nodeWindow is how long a follower may stay silent before it counts as
// not answering: three of ITS OWN sync intervals (it sends them in the
// heartbeat), never less than a floor. An older follower that sends none is
// judged by the primary's own interval.
func nodeWindow(n NodeInfo, primaryIv int) int64 {
	iv := n.Interval
	if iv <= 0 {
		iv = primaryIv
	}
	w := int64(3 * iv)
	if w < minNodeWindow {
		w = minNodeWindow
	}
	return w
}

const minNodeWindow = 120
