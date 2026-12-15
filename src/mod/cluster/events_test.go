package cluster

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func eventMgr(t *testing.T) (*Manager, *fakeClock) {
	t.Helper()
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	m, err := NewManager(Options{ConfDir: t.TempDir(), NodeID: "a", NodeName: "node-a", Version: "1.0", Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	return m, clk
}

func TestEventsRingWrapsAtTwoHundred(t *testing.T) {
	m, clk := eventMgr(t)
	for i := 0; i < 230; i++ {
		clk.Add(time.Second)
		m.Emit("test", SevInfo, "", "event "+itoa(i))
	}
	evs := m.Events(200, 0)
	if len(evs) != 200 {
		t.Fatalf("%d events kept", len(evs))
	}
	if evs[0].Text != "event 229" || evs[199].Text != "event 30" {
		t.Fatalf("newest %q oldest %q", evs[0].Text, evs[199].Text)
	}
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func TestEventsDedupeConsecutive(t *testing.T) {
	m, clk := eventMgr(t)
	m.Emit("sync.error", SevWarn, "", "Sync failed: could not reach the primary")
	clk.Add(time.Minute)
	m.Emit("sync.error", SevWarn, "", "Sync failed: could not reach the primary")
	clk.Add(time.Minute)
	m.Emit("sync.error", SevWarn, "", "Sync failed: could not reach the primary")
	evs := m.Events(10, 0)
	if len(evs) != 1 || evs[0].Count != 3 || evs[0].At != clk.Now().Unix() {
		t.Fatalf("%+v", evs)
	}
	// a different event in between breaks the run
	m.Emit("sync.ok", SevInfo, "", "Sync works again")
	m.Emit("sync.error", SevWarn, "", "Sync failed: could not reach the primary")
	if evs = m.Events(10, 0); len(evs) != 3 || evs[0].Count != 0 {
		t.Fatalf("%+v", evs)
	}
}

func TestEventsPersistReloadAndPerms(t *testing.T) {
	m, _ := eventMgr(t)
	m.Emit("vip.took", SevInfo, "node-a", "node-a took over the floating IP 192.0.2.10")
	m.FlushEvents()
	p := filepath.Join(m.opt.ConfDir, ".cluster", "events.json")
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	if _, err := os.Stat(p + ".tmp"); err == nil {
		t.Error("temporary file left behind")
	}
	m2, err := NewManager(Options{ConfDir: m.opt.ConfDir, NodeID: "a", Version: "1.0"})
	if err != nil {
		t.Fatal(err)
	}
	evs := m2.Events(10, 0)
	if len(evs) != 1 || evs[0].Node != "node-a" || evs[0].Kind != "vip.took" {
		t.Fatalf("%+v", evs)
	}
	// nothing changed: no rewrite
	os.Remove(p)
	m2.FlushEvents()
	if _, err := os.Stat(p); err == nil {
		t.Error("flushed without a change")
	}
}

func TestEventsCorruptFileTolerated(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, ".cluster"), 0o700)
	os.WriteFile(filepath.Join(dir, ".cluster", "events.json"), []byte("{not json"), 0o600)
	var logged []string
	m, err := NewManager(Options{ConfDir: dir, NodeID: "a", Version: "1.0", InstallSecret: testSecret, Logf: func(f string, a ...any) { logged = append(logged, f) }})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Events(10, 0)) != 0 {
		t.Fatal("events from a corrupt file")
	}
	if len(logged) != 1 {
		t.Fatalf("logged %d times", len(logged))
	}
	m.Emit("x", SevInfo, "", "after")
	m.FlushEvents()
	if len(m2events(t, dir)) != 1 {
		t.Fatal("the file was not replaced by a good one")
	}
}

func m2events(t *testing.T, dir string) []Event {
	t.Helper()
	m, err := NewManager(Options{ConfDir: dir, NodeID: "a", Version: "1.0"})
	if err != nil {
		t.Fatal(err)
	}
	return m.Events(10, 0)
}

// events.json lives in .cluster: no snapshot root may carry it.
func TestEventsNeverEnterSnapshot(t *testing.T) {
	m, _ := eventMgr(t)
	writeTree(t, m.opt.ConfDir)
	m.Emit("x", SevInfo, "", "hello")
	m.FlushEvents()
	for _, certs := range []bool{false, true} {
		p, err := CollectFiles(m.opt.ConfDir, certs)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range p.Files {
			if strings.Contains(f.Path, "events") || strings.HasPrefix(f.Path, StateDirName) {
				t.Errorf("snapshot carries %s", f.Path)
			}
		}
		for _, r := range p.Roots {
			if r == StateDirName {
				t.Error("the state folder is a snapshot root")
			}
		}
	}
	bad := &Payload{Roots: []string{"proxy"}, Files: []FileEntry{{Path: ".cluster/events.json", Data: []byte("[]")}}}
	bad.ContentHash = HashFiles(bad.Files)
	if ValidatePayload(bad) == nil {
		t.Error("ValidatePayload accepts events.json")
	}
	bad2 := &Payload{Roots: []string{".cluster"}}
	if ValidatePayload(bad2) == nil {
		t.Error("ValidatePayload accepts the state root")
	}
}

func TestEventsTextClippedAndRedacted(t *testing.T) {
	m, _ := eventMgr(t)
	m.Emit("x", SevInfo, "", strings.Repeat("é", 500))
	m.Emit("y", "bogus", "", "talked to https://user:hunter2@primary.example/x with Bearer abcdef123456")
	evs := m.Events(10, 0)
	if len([]rune(evs[1].Text)) > eventTextMax {
		t.Errorf("text is %d runes", len([]rune(evs[1].Text)))
	}
	if strings.Contains(evs[0].Text, "hunter2") || strings.Contains(evs[0].Text, "abcdef123456") {
		t.Errorf("secret kept: %s", evs[0].Text)
	}
	if evs[0].Sev != SevInfo {
		t.Errorf("unknown severity kept: %s", evs[0].Sev)
	}
}

func TestEventsPagingAndHandler(t *testing.T) {
	m, clk := eventMgr(t)
	for i := 0; i < 5; i++ {
		clk.Add(time.Minute)
		m.Emit("k", SevInfo, "", "e"+itoa(i))
	}
	w := httptest.NewRecorder()
	m.HandleEvents(w, httptest.NewRequest("GET", RouteEvents+"?limit=2", nil))
	var out struct {
		Events []Event `json:"events"`
		More   bool    `json:"more"`
	}
	json.Unmarshal(w.Body.Bytes(), &out)
	if len(out.Events) != 2 || !out.More || out.Events[0].Text != "e4" {
		t.Fatalf("%s", w.Body.String())
	}
	before := out.Events[1].At
	w = httptest.NewRecorder()
	m.HandleEvents(w, httptest.NewRequest("GET", RouteEvents+"?limit=50&before="+itoa(int(before)), nil))
	json.Unmarshal(w.Body.Bytes(), &out)
	if len(out.Events) != 3 || out.More || out.Events[0].Text != "e2" {
		t.Fatalf("%s", w.Body.String())
	}
}

func TestSyncEventsFromFollower(t *testing.T) {
	p := newPair(t, false)
	ctx := t.Context()
	if err := p.follower.SyncOnce(ctx, false); err != nil {
		t.Fatal(err)
	}
	evs := p.follower.Events(10, 0)
	if len(evs) != 1 || evs[0].Kind != "sync.applied" || !strings.HasPrefix(evs[0].Text, "Sync applied ") {
		t.Fatalf("%+v", evs)
	}
	// unchanged is not logged
	if err := p.follower.SyncOnce(ctx, false); err != nil {
		t.Fatal(err)
	}
	if len(p.follower.Events(10, 0)) != 1 {
		t.Fatalf("unchanged was logged: %+v", p.follower.Events(10, 0))
	}
	// the primary goes away: one event per distinct failure, then "works again"
	p.server.Close()
	for i := 0; i < 3; i++ {
		if p.follower.SyncOnce(ctx, false) == nil {
			t.Fatal("expected a failure")
		}
	}
	evs = p.follower.Events(10, 0)
	if evs[0].Kind != "sync.error" || evs[0].Count != 3 || evs[0].Text != "Sync failed: could not reach the primary" {
		t.Fatalf("%+v", evs[0])
	}
	if strings.Contains(evs[0].Text, p.server.URL) {
		t.Error("the primary's address is in the event")
	}
	_ = errors.New
}

func TestRecordSyncEventWorksAgain(t *testing.T) {
	m, _ := eventMgr(t)
	m.recordSyncEvent("applied", "", errors.New("cannot reach primary: dial tcp 192.0.2.1:443: refused"), 0)
	m.recordSyncEvent("error", "unchanged", nil, 0)
	m.recordSyncEvent("unchanged", "unchanged", nil, 0)
	evs := m.Events(10, 0)
	if len(evs) != 2 || evs[0].Text != "Sync works again" || strings.Contains(evs[1].Text, "192.0.2.1") {
		t.Fatalf("%+v", evs)
	}
	m.recordSyncEvent("unchanged", "applied", nil, 1)
	if e := m.Events(1, 0)[0]; e.Text != "Sync applied 1 file" {
		t.Fatalf("%+v", e)
	}
}
