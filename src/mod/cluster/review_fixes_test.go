package cluster

import (
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TheTractorHacker/dunree/mod/cluster/vip"
)

// Asserts for the review round: each one names the finding it guards.

func followerIn(raw string) VerdictInput {
	self := healthy("proxy2", RoleFollower)
	self.Self = true
	return VerdictInput{Role: RoleFollower, Now: tNow, Interval: 60, Nodes: []DashNode{self},
		Sync: DashSync{Mode: "follower", LastResult: "error", LastError: raw, LastAt: tNow - 30}}
}

// A follower's verdict says the one fix and offers the button that matches the cause.
func TestVerdictSyncFailureFixAndButton(t *testing.T) {
	cases := []struct {
		raw, act, label, reasonHas string
	}{
		{"cannot reach primary: x", FixOpenSettings, "Open Settings", "address under Settings"},
		{"primary rejected the request (check the cluster secret)", FixOpenSettings, "Open Settings", "same cluster secret"},
		{"snapshot signature invalid (wrong cluster secret)", FixOpenSettings, "Open Settings", "same cluster secret"},
		{"refusing stale snapshot version 1 (applied 2)", FixOpenSettings, "Open Settings", "open Settings and press Force sync"},
		{"primary rate limited this node", FixSyncNow, "Sync now", "Wait a minute"},
		{"weird", FixSyncNow, "Sync now", "Show details"},
		{"this snapshot previously prevented a clean start and was rolled back", FixNone, "", "Fix the setting on the primary"},
		{"primary answered HTTP 500", FixNone, "", "Look at the log"},
	}
	for _, c := range cases {
		v := ClusterVerdict(followerIn(c.raw))
		if v.FixAction != c.act || v.FixLabel != c.label || !strings.Contains(v.Reason, c.reasonHas) {
			t.Errorf("%q: %+v", c.raw, v)
		}
		if strings.Contains(v.Reason, "press Sync now and choose Force") {
			t.Errorf("points at a Force option the Dashboard does not have: %s", v.Reason)
		}
	}
}

// An unreadable peer is not proof that nobody holds the address.
func TestVerdictNobodyHoldsNeedsEveryServerRead(t *testing.T) {
	self := healthy("proxy1", RoleStandalone)
	self.Self = true
	v := vip.FlowThisDoneOther
	in := VerdictInput{Role: RoleStandalone, Now: tNow, Nodes: []DashNode{self},
		VIP: DashVIP{State: v, VIP: "192.0.2.50", NodesInstalled: 1, NodesTotal: 2, Unseen: 1, Enabled: true, Known: true}}
	got := ClusterVerdict(in)
	if got.Level == LevelProblem || strings.Contains(got.Reason, "Nobody holds") || !strings.Contains(got.Reason, "cannot see") {
		t.Fatalf("false alarm: %+v", got)
	}
	in.VIP.Unseen = 0
	if got := ClusterVerdict(in); got.Level != LevelProblem || !strings.Contains(got.Reason, "Nobody holds") {
		t.Fatalf("a real outage must stay a problem: %+v", got)
	}
}

// A follower with a slow interval is not "down" by the primary's clock.
func TestVerdictUsesTheFollowersOwnWindow(t *testing.T) {
	self := healthy("primary", RolePrimary)
	self.Self = true
	f := healthy("slow", RoleFollower)
	f.LastSync = tNow - 400
	f.Window = 900
	in := VerdictInput{Role: RolePrimary, Now: tNow, Interval: 60, Nodes: []DashNode{self, f}, Sync: DashSync{Mode: "primary", FollowersTotal: 1}}
	if v := ClusterVerdict(in); v.Level != LevelOK {
		t.Fatalf("%+v", v)
	}
	in.Nodes[1].Window = 0 // an older follower that told nothing: the primary's own value
	if v := ClusterVerdict(in); v.Level != LevelAttention {
		t.Fatalf("%+v", v)
	}
}

func TestPrimaryLearnsFollowerIntervalAndKeepsItHealthy(t *testing.T) {
	p := newPair(t, false)
	noHost := vip.Paths{} // a host that ran the installer itself must not change the verdict
	p.primary.opt.VIP.Paths, p.follower.opt.VIP.Paths = &noHost, &noHost
	iv := 300
	if err := p.follower.Update(ConfigUpdate{SyncIntervalSeconds: &iv}); err != nil {
		t.Fatal(err)
	}
	if err := p.follower.SyncOnce(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	ns := p.primary.Nodes()
	if len(ns) != 1 || ns[0].Interval != 300 {
		t.Fatalf("%+v", ns)
	}
	p.pClock.Add(250 * time.Second) // more than 3 x the primary's 60 s, less than 3 x 300 s
	p.primary.nodeWatchTick()
	d := p.primary.BuildDashboard()
	if d.Nodes[1].Health != "healthy" || d.Verdict.Level != LevelOK {
		t.Fatalf("falsely down: %+v %+v", d.Nodes[1], d.Verdict)
	}
	for _, e := range p.primary.Events(10, 0) {
		if e.Kind == "node.down" {
			t.Fatalf("false down event: %+v", e)
		}
	}
	p.pClock.Add(800 * time.Second)
	p.primary.nodeWatchTick()
	if d := p.primary.BuildDashboard(); d.Nodes[1].Health != "down" {
		t.Fatalf("a really silent follower must still be down: %+v", d.Nodes[1])
	}
}

// Servers that share the default name are told apart by ID.
func TestNodeEventsKeyedByID(t *testing.T) {
	m, clk := eventMgr(t)
	m.noteNodeBeat("id-aaaaaaaa", "Proxy1")
	clk.Add(time.Second)
	m.noteNodeBeat("id-bbbbbbbb", "Proxy1 (id-bbb)")
	evs := m.Events(10, 0)
	if len(evs) != 2 {
		t.Fatalf("the second server's join was lost: %+v", evs)
	}
	m.EmitNode("node.down", SevWarn, "id-aaaaaaaa", "Proxy1", "Proxy1 stopped answering")
	clk.Add(time.Second)
	m.noteNodeBeat("id-bbbbbbbb", "Proxy1 (id-bbb)") // the other one beats: no "came back"
	for _, e := range m.Events(10, 0) {
		if e.Kind == "node.up" {
			t.Fatalf("false came back: %+v", e)
		}
	}
	m.noteNodeBeat("id-aaaaaaaa", "Proxy1")
	if e := m.Events(1, 0)[0]; e.Kind != "node.up" || e.NodeID != "id-aaaaaaaa" {
		t.Fatalf("%+v", e)
	}
	a, b := NodeInfo{ID: "abcdef123", Name: "Proxy1"}, NodeInfo{ID: "uvwxyz987", Name: "Proxy1"}
	all := []NodeInfo{a, b, {ID: "q", Name: "other"}}
	if nodeLabel(a, all) != "Proxy1 (abcdef)" || nodeLabel(b, all) == nodeLabel(a, all) || nodeLabel(all[2], all) != "other" {
		t.Errorf("%q %q %q", nodeLabel(a, all), nodeLabel(b, all), nodeLabel(all[2], all))
	}
}

// Cancel and start over with nothing saved change nothing and say nothing.
func TestVIPResetWithNothingSavedIsSilent(t *testing.T) {
	rec := &auditRec{}
	m, _, _ := resetMgr(t, RoleStandalone, false, rec)
	for _, vals := range []url.Values{{"mode": {"cancel"}}, {"mode": {"startover"}, "confirm": {"1"}}, {"mode": {"cancel"}}} {
		code, out := reset(m, vals)
		if code != 200 || out["ok"] != true || out["removed"] != false {
			t.Fatalf("%v: %d %v", vals, code, out)
		}
	}
	if vipResetMarked(m.opt.ConfDir) {
		t.Error("tombstone written for nothing")
	}
	if len(m.Events(10, 0)) != 0 || len(rec.events) != 0 {
		t.Errorf("events %+v audit %v", m.Events(10, 0), rec.events)
	}
	if _, err := os.Stat(m.vipPath()); err == nil {
		t.Error("a file appeared")
	}
	// a real settings file still gets its tombstone and one event
	saveVIP(t, m)
	rec.events = nil
	before := len(m.Events(10, 0))
	if code, out := reset(m, url.Values{"mode": {"startover"}, "confirm": {"1"}}); code != 200 || out["removed"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if !vipResetMarked(m.opt.ConfDir) || len(m.Events(10, 0)) != before+1 || len(rec.events) != 1 {
		t.Errorf("marked %v events %d audit %d", vipResetMarked(m.opt.ConfDir), len(m.Events(10, 0)), len(rec.events))
	}
}

// Opening the Turn off panel writes nothing to the history; copying does.
func TestVIPScriptOffEventOnlyWhenTheScriptLeaves(t *testing.T) {
	m, h, _ := resetMgr(t, RoleStandalone, false, nil)
	h.marker("abcdef01")
	saveVIP(t, m)
	n := func() int { return len(m.Events(50, 0)) }
	base := n()
	for i := 0; i < 3; i++ {
		if _, w := getJSON(t, m.HandleVIPScript, VIPRouteScript+"?kind=off"); w.Code != 200 {
			t.Fatal(w.Body.String())
		}
	}
	if n() != base {
		t.Fatalf("plain GET wrote %d events", n()-base)
	}
	if _, w := getJSON(t, m.HandleVIPScript, VIPRouteScript+"?kind=off&copied=1"); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if n() != base+1 {
		t.Fatalf("copy wrote %d events", n()-base)
	}
	if e := m.Events(1, 0)[0]; e.Kind != "vip.script" {
		t.Fatalf("%+v", e)
	}
	r := getDownload(m, VIPRouteScript+"?kind=remove&download=1")
	if !strings.HasPrefix(r, "#!/bin/sh") || n() != base+2 {
		t.Fatalf("download: %d events", n()-base)
	}
}

// A follower cannot start over: the flow must not offer it in any state.
func TestFlowFollowerNeverOffersStartOver(t *testing.T) {
	for _, in := range []vip.FlowInput{
		{MarkerHere: true, SelfIdx: -1, KeepalivedUp: true},                       // elsewhere
		{SharedExists: true, Enabled: false, SelfIdx: -1, MarkerHere: true},       // switched off
		{SharedExists: true, Enabled: true, SelfIdx: -1, Nodes: []vip.FlowNode{}}, // the rest
	} {
		f := vip.FlowState(in)
		if f.CanStartOver {
			t.Errorf("%s: canStartOver on a follower", f.State)
		}
		for _, b := range f.Secondary {
			if b.Action == vip.ActionStartOver {
				t.Errorf("%s: start over offered on a follower", f.State)
			}
		}
		if f.State != vip.FlowFirstPending && !f.StartOverHidden {
			t.Errorf("%s: startOverHidden not set", f.State)
		}
	}
}

// Same-second events are paged by sequence number, none lost or repeated.
func TestEventPagingBySequence(t *testing.T) {
	m, _ := eventMgr(t)
	for i := 0; i < 41; i++ {
		m.Emit("test", SevInfo, "", "event "+itoa(i)) // the clock never moves: one second
	}
	seen := map[string]bool{}
	var before int64
	for page := 0; page < 20; page++ {
		evs, more := m.events.listSeq(5, 0, before)
		for _, e := range evs {
			if seen[e.Text] {
				t.Fatalf("repeated %q", e.Text)
			}
			seen[e.Text] = true
			before = e.Seq
		}
		if !more {
			break
		}
	}
	if len(seen) != 41 {
		t.Fatalf("paged %d of 41", len(seen))
	}
	// old files without Seq get one on load
	m.FlushEvents()
}

// The hub says so when a fleet node went silent, and a node when the hub refused it.
func TestVerdictFleetHealth(t *testing.T) {
	self := healthy("n1", RoleNode)
	self.Self = true
	base := VerdictInput{Role: RoleNode, Now: tNow, Nodes: []DashNode{self}, VIP: DashVIP{State: vip.FlowNotSetUp}}
	if v := ClusterVerdict(base); v.Level != LevelOff {
		t.Fatalf("%+v", v)
	}
	for name, f := range map[string]VerdictFleet{
		"rejected": {Rejected: true},
		"error":    {LastResult: "error"},
		"lost":     {LastOK: tNow - 3000},
	} {
		in := base
		in.Fleet = f
		v := ClusterVerdict(in)
		if v.Level != LevelAttention || v.FixAction != FixOpenFleet || !strings.Contains(v.Reason, "hub") {
			t.Errorf("%s: %+v", name, v)
		}
	}
	hub := base
	hub.Role = RoleHub
	hub.Fleet = VerdictFleet{Silent: []string{"edge-3"}}
	if v := ClusterVerdict(hub); v.Level != LevelAttention || !strings.Contains(v.Reason, "edge-3") {
		t.Fatalf("%+v", v)
	}
	ok := base
	ok.Fleet = VerdictFleet{LastOK: tNow - 20, LastResult: "applied"}
	if v := ClusterVerdict(ok); v.Level != LevelOff || v.Title != "Managed by Fleet" {
		t.Fatalf("%+v", v)
	}
}

func getDownload(m *Manager, path string) string {
	w := httptest.NewRecorder()
	m.HandleVIPScript(w, httptest.NewRequest("GET", path, nil))
	return w.Body.String()
}
