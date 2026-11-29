package cluster

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TheTractorHacker/dunree/mod/cluster/vip"
)

const tNow = 1_700_000_000

func healthy(name, role string) DashNode {
	return DashNode{Name: name, Role: role, Health: "healthy", LastSeen: tNow - 5, Version: "1.0"}
}

func TestClusterVerdictTable(t *testing.T) {
	self := healthy("proxy1", RoleStandalone)
	self.Self = true
	vipOK := DashVIP{State: vip.FlowBothDone, VIP: "192.0.2.50", Holder: "proxy1", Holders: 1, NodesInstalled: 2, NodesTotal: 2, Enabled: true, Known: true}
	f2 := healthy("proxy2", RoleFollower)
	f2.LastSync = tNow - 10
	down := f2
	down.Health = "down"
	down.LastSeen = tNow - 4000
	stuck := f2
	stuck.LastSync = tNow - 1200
	failed := f2
	failed.SyncFailed = true
	skew := f2
	skew.VersionSkew, skew.Version = true, "0.9"
	prim := healthy("Primary", RolePrimary)
	pself := self
	pself.Role = RoleFollower

	cases := []struct {
		name   string
		in     VerdictInput
		level  string
		fix    string
		reason string
	}{
		{"standalone nothing", VerdictInput{Role: RoleStandalone, Now: tNow, Nodes: []DashNode{self}, VIP: DashVIP{State: vip.FlowNotSetUp}}, LevelOff, FixOpenSettings, "Each server runs on its own"},
		{"primary all fresh", VerdictInput{Role: RolePrimary, Now: tNow, Interval: 60, Nodes: []DashNode{self, f2}, Sync: DashSync{Mode: "primary", FollowersTotal: 1, FollowersUpToDate: 1}}, LevelOK, FixNone, "followers are up to date"},
		{"primary with floating ip ok", VerdictInput{Role: RolePrimary, Now: tNow, Interval: 60, Nodes: []DashNode{self, f2}, Sync: DashSync{Mode: "primary", FollowersTotal: 1}, VIP: vipOK}, LevelOK, FixNone, "proxy1 answers on 192.0.2.50"},
		{"follower sync error", VerdictInput{Role: RoleFollower, Now: tNow, Interval: 60, Nodes: []DashNode{pself, prim}, Sync: DashSync{Mode: "follower", LastResult: "error", LastError: "cannot reach primary: x", LastAt: tNow - 30}}, LevelAttention, FixOpenSettings, "could not reach the primary"},
		{"follower old sync", VerdictInput{Role: RoleFollower, Now: tNow, Interval: 60, Nodes: []DashNode{pself, prim}, Sync: DashSync{Mode: "follower", LastResult: "unchanged", LastAt: tNow - 1200}}, LevelAttention, FixSyncNow, "has not synced for 20 minutes"},
		{"follower never synced", VerdictInput{Role: RoleFollower, Now: tNow, Interval: 60, Nodes: []DashNode{pself}, Sync: DashSync{Mode: "follower"}}, LevelUnknown, FixSyncNow, "not talked to the primary"},
		{"silent follower", VerdictInput{Role: RolePrimary, Now: tNow, Interval: 60, Nodes: []DashNode{self, down}, Sync: DashSync{Mode: "primary", FollowersTotal: 1}}, LevelAttention, FixNone, "proxy2 is not answering"},
		{"follower stuck", VerdictInput{Role: RolePrimary, Now: tNow, Interval: 60, Nodes: []DashNode{self, stuck}, Sync: DashSync{Mode: "primary", FollowersTotal: 1}}, LevelAttention, FixOpenSettings, "proxy2 has not synced for 20 minutes"},
		{"follower failed", VerdictInput{Role: RolePrimary, Now: tNow, Interval: 60, Nodes: []DashNode{self, failed}, Sync: DashSync{Mode: "primary", FollowersTotal: 1}}, LevelAttention, FixOpenSettings, "proxy2 could not sync"},
		{"version skew", VerdictInput{Role: RolePrimary, Now: tNow, Interval: 60, Nodes: []DashNode{self, skew}, Sync: DashSync{Mode: "primary", FollowersTotal: 1}}, LevelAttention, FixNone, "another Dunree version (0.9)"},
		{"nobody holds", VerdictInput{Role: RoleStandalone, Now: tNow, Nodes: []DashNode{self}, VIP: DashVIP{State: vip.FlowThisDoneOther, VIP: "192.0.2.50", NodesInstalled: 2, NodesTotal: 2, Enabled: true, Known: true}}, LevelProblem, FixOpenVIP, "Nobody holds the floating IP 192.0.2.50"},
		{"split brain", VerdictInput{Role: RoleStandalone, Now: tNow, Nodes: []DashNode{self}, VIP: DashVIP{State: vip.FlowBothDone, VIP: "192.0.2.50", Holders: 2, NodesInstalled: 2, NodesTotal: 2, Enabled: true, Known: true}}, LevelProblem, FixOpenVIP, "Both servers hold the floating IP"},
		{"problem beats attention", VerdictInput{Role: RolePrimary, Now: tNow, Interval: 60, Nodes: []DashNode{self, down}, Sync: DashSync{Mode: "primary", FollowersTotal: 1}, VIP: DashVIP{State: vip.FlowBothDone, VIP: "192.0.2.50", NodesInstalled: 2, NodesTotal: 2, Enabled: true, Known: true}}, LevelProblem, FixOpenVIP, "Nobody holds"},
		{"setup unfinished", VerdictInput{Role: RoleStandalone, Now: tNow, Nodes: []DashNode{self}, VIP: DashVIP{State: vip.FlowThisDoneOther, VIP: "192.0.2.50", Holder: "proxy1", Holders: 1, NodesInstalled: 1, NodesTotal: 2, Pending: "proxy2", Enabled: true, Known: true}}, LevelAttention, FixOpenVIP, "proxy2 still needs the floating IP turned on"},
		{"mismatch", VerdictInput{Role: RoleStandalone, Now: tNow, Nodes: []DashNode{self}, VIP: DashVIP{State: vip.FlowMismatch, VIP: "192.0.2.50", Holder: "proxy1", Holders: 1, NodesInstalled: 2, NodesTotal: 2, Enabled: true, Known: true}}, LevelAttention, FixOpenVIP, "older floating IP settings"},
		{"vip status unreadable", VerdictInput{Role: RoleStandalone, Now: tNow, Nodes: []DashNode{self}, VIP: DashVIP{State: vip.FlowBothDone, VIP: "192.0.2.50", Enabled: true}}, LevelUnknown, FixOpenVIP, "could not be read"},
		{"floating ip switched off in dunree stays quiet", VerdictInput{Role: RoleStandalone, Now: tNow, Nodes: []DashNode{self}, VIP: DashVIP{State: vip.FlowOff, VIP: "192.0.2.50"}}, LevelOK, FixNone, ""},
		{"floating ip script ran here, settings elsewhere", VerdictInput{Role: RoleStandalone, Now: tNow, Nodes: []DashNode{self}, VIP: DashVIP{State: vip.FlowElsewhere, VIP: "192.0.2.50"}}, LevelUnknown, FixOpenVIP, "settings are not saved here"},
		{"fleet node without vip", VerdictInput{Role: RoleNode, Now: tNow, Nodes: []DashNode{self}, VIP: DashVIP{State: vip.FlowNotSetUp}}, LevelOff, FixOpenFleet, "managed by Fleet"},
		{"fleet hub with vip problem", VerdictInput{Role: RoleHub, Now: tNow, Nodes: []DashNode{self}, VIP: DashVIP{State: vip.FlowBothDone, VIP: "192.0.2.50", NodesInstalled: 2, NodesTotal: 2, Enabled: true, Known: true}}, LevelProblem, FixOpenVIP, "Nobody holds"},
		{"two things", VerdictInput{Role: RolePrimary, Now: tNow, Interval: 60, Nodes: []DashNode{self, down, skew}, Sync: DashSync{Mode: "primary", FollowersTotal: 2}}, LevelAttention, FixNone, "1 more thing to check"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := ClusterVerdict(c.in)
			if v.Level != c.level || v.FixAction != c.fix || !strings.Contains(v.Reason, c.reason) {
				t.Fatalf("got %+v\nwant level %s fix %s reason %q", v, c.level, c.fix, c.reason)
			}
			if v.Title == "" {
				t.Error("no title")
			}
			if (v.FixAction != FixNone) != (v.FixLabel != "") {
				t.Errorf("fix %q label %q", v.FixAction, v.FixLabel)
			}
		})
	}
	// off offers two ways in
	if v := ClusterVerdict(cases[0].in); v.AltAction != FixOpenVIP || v.AltLabel == "" {
		t.Errorf("%+v", v)
	}
}

func TestSyncFailurePlainAndOneFix(t *testing.T) {
	for _, raw := range []string{
		"cannot reach primary: Get \"https://192.0.2.9/api/x\": dial tcp: refused",
		"primary rejected the request (check the cluster secret)",
		"primary rate limited this node",
		"refusing stale snapshot version 1 (applied 2)",
		"this snapshot previously prevented a clean start and was rolled back",
		"snapshot signature invalid (wrong cluster secret or tampered data)",
		"snapshot rejected by validation, previous configuration kept: x",
		"primary answered HTTP 500",
		"weird",
	} {
		code, text, fix := syncFailure(raw)
		if code == "" || text == "" || fix == "" || strings.Contains(text, "192.0.2.9") || strings.Contains(fix, "http") {
			t.Errorf("%q -> %q %q %q", raw, code, text, fix)
		}
	}
}

func TestDashboardStandaloneHandler(t *testing.T) {
	m := newSimpleMgr(t, "192.0.2.11/24", nil)
	w := httptest.NewRecorder()
	m.HandleDashboard(w, httptest.NewRequest("GET", RouteDashboard, nil))
	var d Dashboard
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.Verdict.Level != LevelOff || d.Role != RoleStandalone || len(d.Nodes) != 1 || !d.Nodes[0].Self || d.Now == 0 || d.Flow.State != vip.FlowNotSetUp {
		t.Fatalf("%s", w.Body.String())
	}
	if len(d.Events) != 0 {
		t.Error("events on a fresh node")
	}
	if strings.Contains(w.Body.String(), `"events":null`) {
		t.Error("events must be an empty list, not null")
	}
}

func TestDashboardPrimaryWithFollowersAndVIP(t *testing.T) {
	p := newPair(t, false)
	// a host that ran the installer itself (the marker file) must not change what these tests expect
	noHost := vip.Paths{}
	p.primary.opt.VIP.Paths, p.follower.opt.VIP.Paths = &noHost, &noHost
	if err := p.follower.SyncOnce(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	d := p.primary.BuildDashboard()
	if d.Role != RolePrimary || d.Sync.Mode != "primary" || d.Sync.FollowersTotal != 1 || d.Sync.FollowersUpToDate != 1 {
		t.Fatalf("%+v", d.Sync)
	}
	if len(d.Nodes) != 2 || d.Nodes[0].Role != RolePrimary || !d.Nodes[0].Self || d.Nodes[1].Name != "fol" || d.Nodes[1].Health != "healthy" || d.Nodes[1].UpToDate == nil || !*d.Nodes[1].UpToDate {
		t.Fatalf("%+v", d.Nodes)
	}
	if d.Verdict.Level != LevelOK || !strings.Contains(d.Verdict.Reason, "1 followers are up to date") && !strings.Contains(d.Verdict.Reason, "up to date") {
		t.Fatalf("%+v", d.Verdict)
	}
	// the follower's view
	fd := p.follower.BuildDashboard()
	if fd.Sync.Mode != "follower" || fd.Sync.LastResult != "applied" || fd.Nodes[1].Role != RolePrimary || fd.Verdict.Level != LevelOK {
		t.Fatalf("%+v %+v", fd.Sync, fd.Verdict)
	}
	// the primary goes silent
	p.server.Close()
	p.fClock.Add(10 * time.Minute)
	p.follower.SyncOnce(t.Context(), false)
	fd = p.follower.BuildDashboard()
	if fd.Verdict.Level != LevelAttention || fd.Verdict.FixAction != FixOpenSettings || fd.Sync.Fix == "" || fd.Nodes[1].Health != "down" {
		t.Fatalf("%+v %+v", fd.Verdict, fd.Nodes)
	}
	// and the primary sees the follower stop answering
	p.pClock.Add(10 * time.Minute)
	if pd := p.primary.BuildDashboard(); pd.Nodes[1].Health != "down" || pd.Verdict.Level != LevelAttention {
		t.Fatalf("%+v", pd.Verdict)
	}
}

func TestNodeWatchEvents(t *testing.T) {
	p := newPair(t, false)
	p.follower.SyncOnce(t.Context(), false)
	// the heartbeat made the primary note the node
	if evs := p.primary.Events(10, 0); len(evs) != 1 || evs[0].Kind != "node.joined" || evs[0].Text != "fol joined the cluster" {
		t.Fatalf("%+v", evs)
	}
	p.follower.SyncOnce(t.Context(), false)
	if len(p.primary.Events(10, 0)) != 1 {
		t.Error("a second heartbeat made a second event")
	}
	p.pClock.Add(10 * time.Minute)
	p.primary.nodeWatchTick()
	p.primary.nodeWatchTick()
	evs := p.primary.Events(10, 0)
	if len(evs) != 2 || evs[0].Kind != "node.down" || evs[0].Text != "fol stopped answering" {
		t.Fatalf("%+v", evs)
	}
	p.fClock.Add(10 * time.Minute) // the token is bound to the clock
	p.follower.SyncOnce(t.Context(), false)
	if evs = p.primary.Events(1, 0); evs[0].Kind != "node.up" || evs[0].Text != "fol came back" {
		t.Fatalf("%+v", evs)
	}
}
