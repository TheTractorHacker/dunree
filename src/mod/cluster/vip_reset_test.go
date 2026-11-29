package cluster

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheTractorHacker/dunree/mod/cluster/vip"
)

// mutLister is a host whose addresses the test changes while it runs.
type mutLister struct {
	mu   sync.Mutex
	addr []string
}

func (l *mutLister) set(a ...string) { l.mu.Lock(); l.addr = a; l.mu.Unlock() }
func (l *mutLister) Interfaces() ([]vip.IfaceInfo, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ii := vip.IfaceInfo{Name: "ens18", Up: true}
	for _, a := range l.addr {
		ii.Addrs = append(ii.Addrs, netip.MustParsePrefix(a))
	}
	return []vip.IfaceInfo{ii}, nil
}

// hostTree is a temp root with a marker, a pid file and /proc entry, so the
// status reader sees "installed" and "keepalived running" like on a real host.
type hostTree struct{ dir string }

func newHostTree(t *testing.T) *hostTree { return &hostTree{dir: t.TempDir()} }
func (h *hostTree) paths() vip.Paths {
	return vip.Paths{MarkerFile: filepath.Join(h.dir, "marker"), PidFile: filepath.Join(h.dir, "pid"), ProcDir: filepath.Join(h.dir, "proc"), ConfFile: filepath.Join(h.dir, "keepalived.conf")}
}
func (h *hostTree) marker(fp string) {
	os.WriteFile(h.paths().MarkerFile, []byte("fingerprint="+fp+"\nmember=192.0.2.11\nvip=192.0.2.10\npeers=192.0.2.12\n"), 0o644)
}
func (h *hostTree) running(on bool) {
	os.MkdirAll(filepath.Join(h.dir, "proc", "42"), 0o755)
	os.WriteFile(filepath.Join(h.dir, "proc", "42", "comm"), []byte("keepalived\n"), 0o644)
	if on {
		os.WriteFile(h.paths().PidFile, []byte("42\n"), 0o644)
	} else {
		os.Remove(h.paths().PidFile)
	}
}

func resetMgr(t *testing.T, role string, allowEdits bool, rec *auditRec) (*Manager, *hostTree, *mutLister) {
	t.Helper()
	h := newHostTree(t)
	ml := &mutLister{}
	ml.set("192.0.2.11/24")
	vo := vipTestOptions("192.0.2.11/24", rec)
	vo.Lister = ml
	p := h.paths()
	vo.Paths = &p
	m, err := NewManager(Options{ConfDir: t.TempDir(), NodeID: "a", NodeName: "node-a", Version: "1.0", AllowLocalEdits: allowEdits, VIP: vo})
	if err != nil {
		t.Fatal(err)
	}
	if role != RoleStandalone {
		r := role
		if err := m.Update(ConfigUpdate{Role: &r, Secret: strPtr(testSecret), PrimaryURL: strPtr("http://192.0.2.99:1")}); err != nil {
			t.Fatal(err)
		}
	}
	resetPeers()
	return m, h, ml
}

func saveVIP(t *testing.T, m *Manager) {
	t.Helper()
	w := vipPost(m.HandleVIPShared, VIPRouteShared, url.Values{"config": {vipDoc}, "password": {"Xb7kQ2mT"}})
	if errOf(w) != "" {
		t.Fatalf("save: %s", w.Body.String())
	}
}

func reset(m *Manager, vals url.Values) (int, map[string]any) {
	w := vipPost(m.HandleVIPReset, VIPRouteReset, vals)
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestVIPStartOverRemovesSettingsAndLocalOnly(t *testing.T) {
	rec := &auditRec{}
	m, h, _ := resetMgr(t, RoleStandalone, false, rec)
	h.marker("abcdef01") // this server runs the script: start over must not touch it
	saveVIP(t, m)
	vipPost(m.HandleVIPLocal, VIPRouteLocal, url.Values{"config": {`{"interface":"ens18","priorityOverride":90}`}})
	writeTree(t, m.opt.ConfDir)
	rec.events = nil

	if code, out := reset(m, url.Values{"mode": {"startover"}}); code != 400 || out["fix"] == "" {
		t.Fatalf("no confirm: %d %v", code, out)
	}
	if !m.VIPExists() {
		t.Fatal("deleted without confirmation")
	}
	code, out := reset(m, url.Values{"mode": {"startover"}, "confirm": {"1"}})
	if code != 200 || out["ok"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if m.VIPExists() {
		t.Error("vip.json still there")
	}
	if (m.VIPLocal() != vip.Local{}) {
		t.Errorf("local kept: %+v", m.VIPLocal())
	}
	if _, err := os.Stat(filepath.Join(m.opt.ConfDir, "proxy", "a.config")); err != nil {
		t.Error("another conf file was touched")
	}
	if _, err := os.Stat(h.paths().MarkerFile); err != nil {
		t.Error("the host marker was touched")
	}
	if len(rec.events) != 1 || !strings.HasPrefix(rec.events[0], "cluster.vip.reset ") || strings.Contains(rec.events[0], "Xb7kQ2mT") {
		t.Fatalf("audit: %v", rec.events)
	}
	if e := m.Events(1, 0)[0]; e.Kind != "vip.reset" || !strings.Contains(e.Text, "started over") {
		t.Fatalf("%+v", e)
	}
	// cluster.json keeps the rest of its content
	b, _ := os.ReadFile(filepath.Join(m.opt.ConfDir, "cluster.json"))
	if strings.Contains(string(b), "vipLocal") {
		t.Errorf("cluster.json: %s", b)
	}
	// repeat is harmless
	if code, _ = reset(m, url.Values{"mode": {"startover"}, "confirm": {"1"}}); code != 200 {
		t.Errorf("second start over: %d", code)
	}
	// the status now says "elsewhere": the marker is still there
	st, _ := getJSON(t, m.HandleVIPStatus, VIPRouteStatus)
	if fl := st["flow"].(map[string]any); fl["state"] != vip.FlowElsewhere {
		t.Fatalf("%v", fl)
	}
}

func TestVIPResetMethodAndModeErrors(t *testing.T) {
	m, _, _ := resetMgr(t, RoleStandalone, false, nil)
	w := httptest.NewRecorder()
	m.HandleVIPReset(w, httptest.NewRequest("GET", VIPRouteReset, nil))
	if w.Code != 405 {
		t.Errorf("GET: %d", w.Code)
	}
	if code, out := reset(m, url.Values{"mode": {"nuke"}}); code != 400 || out["error"] == "" || out["fix"] == "" {
		t.Errorf("%d %v", code, out)
	}
}

func TestVIPResetRefusedOnFollowerWithoutLocalEdits(t *testing.T) {
	m, _, _ := resetMgr(t, RoleFollower, false, nil)
	saveVIPDirect(t, m)
	for _, mode := range []string{"cancel", "startover"} {
		code, out := reset(m, url.Values{"mode": {mode}, "confirm": {"1"}})
		if code != 403 || !strings.Contains(out["fix"].(string), "primary") {
			t.Fatalf("%s: %d %v", mode, code, out)
		}
	}
	if !m.VIPExists() {
		t.Fatal("a follower deleted the primary's settings")
	}
	// the handler itself refuses with the plain {error, fix} (the generic follower guard would answer without a fix)
	if m.isSyncedWrite(httptest.NewRequest("POST", VIPRouteReset, nil), false) {
		t.Error("the reset route must reach its own handler, which says where to start over")
	}
	// with -cluster_allow_local_edits it is allowed
	m2, _, _ := resetMgr(t, RoleFollower, true, nil)
	saveVIPDirect(t, m2)
	if code, _ := reset(m2, url.Values{"mode": {"startover"}, "confirm": {"1"}}); code != 200 || m2.VIPExists() {
		t.Fatalf("with local edits: %d", code)
	}
}

// saveVIPDirect writes the file the way a synced snapshot would (a follower's handler refuses).
func saveVIPDirect(t *testing.T, m *Manager) {
	t.Helper()
	s, err := vip.ParseShared([]byte(vipDoc), vip.Defaults(true))
	if err != nil {
		t.Fatal(err)
	}
	s.Password = "Xb7kQ2mT"
	if err := m.saveVIPShared(&s); err != nil {
		t.Fatal(err)
	}
}

func TestVIPCancelRefusedWhenAServerIsInstalled(t *testing.T) {
	// this server
	m, h, _ := resetMgr(t, RoleStandalone, false, nil)
	saveVIP(t, m)
	h.marker("abcdef01")
	m.vipStatus.Invalidate()
	code, out := reset(m, url.Values{"mode": {"cancel"}})
	if code != 409 || out["fix"] == "" || !m.VIPExists() {
		t.Fatalf("%d %v", code, out)
	}
	// the other server reports installed
	m2, _, _ := resetMgr(t, RoleStandalone, false, nil)
	saveVIP(t, m2)
	m2.opt.VIP.HTTPBody = func(u string) ([]byte, error) {
		return []byte(`{"version":"1.0","vip":{"held":false,"keepalived":"yes","installed":"abcdef01"}}`), nil
	}
	resetPeers()
	if code, _ = reset(m2, url.Values{"mode": {"cancel"}}); code != 409 || !m2.VIPExists() {
		t.Fatalf("peer installed: %d", code)
	}
	// nothing installed anywhere: it works and is a plain delete
	m3, _, _ := resetMgr(t, RoleStandalone, false, nil)
	saveVIP(t, m3)
	m3.opt.VIP.HTTPBody = func(string) ([]byte, error) { return []byte(`{"version":"1.0"}`), nil }
	resetPeers()
	if code, out = reset(m3, url.Values{"mode": {"cancel"}}); code != 200 || m3.VIPExists() {
		t.Fatalf("cancel: %d %v", code, out)
	}
	if e := m3.Events(1, 0)[0]; e.Text != "Floating IP setup cancelled" {
		t.Fatalf("%+v", e)
	}
}

// After Start over on the primary the ha root stays in the snapshot with no
// file, so a follower's next apply deletes its copy.
func TestVIPStartOverReachesFollowerThroughSnapshot(t *testing.T) {
	p := newPair(t, false)
	saveVIP(t, p.primary)
	if err := p.follower.SyncOnce(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if !p.follower.VIPExists() {
		t.Fatal("the follower did not get the settings")
	}
	if code, _ := reset(p.primary, url.Values{"mode": {"startover"}, "confirm": {"1"}}); code != 200 {
		t.Fatal(code)
	}
	if p.primary.VIPExists() {
		t.Fatal("primary still has it")
	}
	pl, _ := CollectFiles(p.pDir, false)
	hasHA := false
	for _, r := range pl.Roots {
		hasHA = hasHA || r == "ha"
	}
	for _, f := range pl.Files {
		if strings.HasPrefix(f.Path, "ha/") {
			t.Errorf("snapshot carries %s", f.Path)
		}
	}
	if !hasHA {
		t.Fatal("the ha root vanished from the snapshot, followers would keep their copy")
	}
	if err := p.follower.SyncOnce(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if p.follower.VIPExists() {
		t.Fatal("the follower still has the floating IP settings")
	}
	if _, err := os.Stat(filepath.Join(p.fDir, "proxy", "a.config")); err != nil {
		t.Error("the follower lost other files")
	}
}

func TestVIPNeverUsedNodeSnapshotUnchangedByTombstoneCode(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir)
	a, _ := CollectFiles(dir, false)
	for _, r := range a.Roots {
		if r == "ha" {
			t.Fatal("ha root without the feature")
		}
	}
}

func TestVIPWatcherRecordsEdgesOnly(t *testing.T) {
	m, h, ml := resetMgr(t, RoleStandalone, false, nil)
	saveVIP(t, m)
	h.running(true)
	m.opt.VIP.HTTPBody = func(string) ([]byte, error) { return nil, os.ErrNotExist }
	w := &vipWatcher{}
	tick := func() { m.vipStatus.Invalidate(); m.vipWatchTick(w) }

	tick() // baseline: not held, keepalived running
	if len(m.Events(10, 0)) != 1 {
		// only the "settings saved" event
		t.Fatalf("baseline recorded something: %+v", m.Events(10, 0))
	}
	tick()
	ml.set("192.0.2.11/24", "192.0.2.10/24") // takes over
	tick()
	tick()
	ml.set("192.0.2.11/24")
	h.running(false)
	tick()
	h.running(true)
	tick()
	var texts []string
	for _, e := range m.Events(10, 0) {
		texts = append(texts, e.Text)
	}
	want := []string{"keepalived is running again on node-a", "keepalived stopped on node-a", "node-a gave up the floating IP 192.0.2.10", "node-a took over the floating IP 192.0.2.10", "Floating IP settings saved"}
	if strings.Join(texts, "|") != strings.Join(want, "|") {
		t.Fatalf("events:\n%v", texts)
	}
	if got := m.vipHolderSince("node-a"); got != 0 {
		t.Errorf("holder since after giving up: %d", got)
	}
	ml.set("192.0.2.11/24", "192.0.2.10/24")
	tick()
	if m.vipHolderSince("node-a") == 0 {
		t.Error("no holder time after taking over")
	}
	// switching it off in Dunree resets the baseline: no event for the first look after it is on again
	s, _, _ := m.LoadVIPShared()
	s.Enabled = false
	m.saveVIPShared(&s)
	n := len(m.Events(200, 0))
	ml.set("192.0.2.11/24")
	tick()
	if len(m.Events(200, 0)) != n || w.primed {
		t.Error("watched while switched off")
	}
	s.Enabled = true
	m.saveVIPShared(&s)
	tick()
	if len(m.Events(200, 0)) != n {
		t.Error("the first look after switching on was not a baseline")
	}
}

func TestVIPWatcherSeesPeerFailover(t *testing.T) {
	m, h, ml := resetMgr(t, RoleStandalone, false, nil)
	saveVIP(t, m)
	h.running(true)
	h.marker("abcdef01")
	held := false
	m.opt.VIP.HTTPBody = func(string) ([]byte, error) {
		b := `{"version":"1.0","vip":{"held":` + map[bool]string{true: "true", false: "false"}[held] + `,"keepalived":"yes","installed":"abcdef01"}}`
		return []byte(b), nil
	}
	_ = ml
	w := &vipWatcher{}
	tick := func() { resetPeers(); m.vipStatus.Invalidate(); m.vipWatchTick(w) }
	tick()
	held = true
	tick()
	held = false
	tick()
	evs := m.Events(2, 0)
	if evs[0].Text != "node-b gave up the floating IP 192.0.2.10" || evs[1].Text != "node-b now holds the floating IP 192.0.2.10" {
		t.Fatalf("%+v", evs)
	}
}

func TestVIPScriptOffAndRemoveHandler(t *testing.T) {
	rec := &auditRec{}
	m, h, _ := resetMgr(t, RoleStandalone, false, rec)
	saveVIP(t, m)
	rec.events = nil
	for _, kind := range []string{"off", "remove"} {
		out, w := getJSON(t, m.HandleVIPScript, VIPRouteScript+"?kind="+kind)
		sc, _ := out["script"].(string)
		if w.Code != 200 || !strings.Contains(sc, `D_KIND='`+kind+`'`) || !strings.Contains(sc, "dunree_main </dev/null") {
			t.Fatalf("%s: %d %s", kind, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "Xb7kQ2mT") {
			t.Error("the password is in a stop script")
		}
	}
	if len(rec.events) != 2 || !strings.Contains(rec.events[0], `"kind":"off"`) || !strings.HasPrefix(rec.events[1], "cluster.vip.generate ") {
		t.Fatalf("audit: %v", rec.events)
	}
	// after Start over, the marker alone is enough
	h.marker("abcdef01")
	reset(m, url.Values{"mode": {"startover"}, "confirm": {"1"}})
	out, w := getJSON(t, m.HandleVIPScript, VIPRouteScript+"?kind=remove")
	if w.Code != 200 || !strings.Contains(out["script"].(string), `D_VIP='192.0.2.10'`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	// download
	r := httptest.NewRequest("GET", VIPRouteScript+"?kind=off&download=1", nil)
	rw := httptest.NewRecorder()
	m.HandleVIPScript(rw, r)
	if !strings.HasPrefix(rw.Body.String(), "#!/bin/sh\n") || !strings.Contains(rw.Header().Get("Content-Disposition"), "-off-") {
		t.Fatalf("%s", rw.Header())
	}
	// nothing known: a plain {error, fix}
	m2, _, _ := resetMgr(t, RoleStandalone, false, nil)
	out, w = getJSON(t, m2.HandleVIPScript, VIPRouteScript+"?kind=off")
	if w.Code != 409 || out["error"] == "" || out["fix"] == "" {
		t.Fatalf("%d %v", w.Code, out)
	}
	// unknown kind
	if _, w = getJSON(t, m.HandleVIPScript, VIPRouteScript+"?kind=format"); w.Code != 400 {
		t.Errorf("unknown kind: %d", w.Code)
	}
}

func TestVIPStatusCarriesFlow(t *testing.T) {
	m, h, _ := resetMgr(t, RoleStandalone, false, nil)
	st, _ := getJSON(t, m.HandleVIPStatus, VIPRouteStatus)
	if st["flow"].(map[string]any)["state"] != vip.FlowNotSetUp || st["flowDraft"].(map[string]any)["state"] != vip.FlowDrafting {
		t.Fatalf("%v", st)
	}
	saveVIP(t, m)
	st, _ = getJSON(t, m.HandleVIPStatus, VIPRouteStatus)
	fp := st["status"].(map[string]any)["fingerprint"].(string)
	m.opt.VIP.HTTPBody = func(string) ([]byte, error) {
		return []byte(`{"version":"1.0","vip":{"held":false,"keepalived":"yes","installed":"` + fp + `"}}`), nil
	}
	resetPeers()
	st, _ = getJSON(t, m.HandleVIPStatus, VIPRouteStatus)
	fl := st["flow"].(map[string]any)
	if fl["state"] != vip.FlowOtherDoneThis || fl["primary"].(map[string]any)["action"] != vip.ActionCopyThis {
		t.Fatalf("%v", fl)
	}
	if _, has := st["flowDraft"]; has {
		t.Error("flowDraft with saved settings")
	}
	_ = h
	_ = time.Second
}
