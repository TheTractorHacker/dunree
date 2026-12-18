package streamproxy

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHourBucketsAndTodayBytes(t *testing.T) {
	s := newStreamStats()
	c := s.open("192.0.2.1")
	s.addIn(1000, c)
	s.addOut(5000, c)
	snap := s.snapshot()
	if len(snap.Hours) != 24 {
		t.Fatalf("24 points expected, got %d", len(snap.Hours))
	}
	last := snap.Hours[23]
	if last.BytesIn != 1000 || last.BytesOut != 5000 || last.Conns != 1 || last.Peak != 1 {
		t.Fatalf("current hour: %+v", last)
	}
	for i := 0; i < 23; i++ {
		if snap.Hours[i].Hour >= last.Hour {
			t.Fatal("hours must run oldest first")
		}
	}
	// the sampler moves the byte counters into the next hour when the clock does
	s.mu.Lock()
	s.rollHour(time.Now().Add(time.Hour))
	s.mu.Unlock()
	s.addIn(7, c)
	s.mu.Lock()
	b := s.bucket()
	s.mu.Unlock()
	if b.bytesIn != 7 || b.peak != 1 {
		t.Fatalf("new hour bucket: %+v (the open connection counts toward its peak)", b)
	}
	// 25 slots: an old hour is replaced, not accumulated into
	s.mu.Lock()
	s.rollHour(time.Now().Add(26 * time.Hour))
	s.mu.Unlock()
	if s.bucket().bytesIn != 0 {
		t.Fatal("a slot reused 25 hours later must start from zero")
	}
}

func TestPeakIsTodaysAndHasATime(t *testing.T) {
	s := newStreamStats()
	s.open("192.0.2.1")
	s.open("192.0.2.2")
	snap := s.snapshot()
	if snap.PeakConcurrent != 2 || snap.PeakAt == 0 || time.Since(time.Unix(snap.PeakAt, 0)) > time.Minute {
		t.Fatalf("peak: %+v", snap)
	}
	s.mu.Lock()
	s.peakDay = "2000-01-01"
	s.mu.Unlock()
	if p := s.snapshot(); p.PeakConcurrent != 0 || p.PeakAt != 0 {
		t.Fatalf("yesterday's peak must not show today: %+v", p)
	}
}

func TestAnsweringHistory(t *testing.T) {
	s := newStreamStats()
	if p := s.snapshot(); p.AnsweringPct != -1 || p.HealthChecks != 0 {
		t.Fatalf("no check yet means -1: %+v", p)
	}
	now := time.Now()
	for i := 0; i < 9; i++ {
		s.recordHealth(true, now.Add(-time.Duration(i)*time.Minute))
	}
	s.recordHealth(false, now.Add(-30*time.Minute))
	p := s.snapshot()
	if p.AnsweringPct != 90 || p.HealthChecks != 10 || p.LastDownAt == 0 {
		t.Fatalf("90%% of 10 checks: %+v", p)
	}
	// checks older than a day do not count
	s.recordHealth(false, now.Add(-48*time.Hour))
	if p := s.snapshot(); p.HealthChecks != 10 {
		t.Fatalf("old check counted: %+v", p)
	}
	// the history is bounded
	for i := 0; i < healthKeep+50; i++ {
		s.recordHealth(true, now)
	}
	if len(s.health) > healthKeep {
		t.Fatalf("health history grew to %d", len(s.health))
	}
}

func TestLastSeenFollowsTraffic(t *testing.T) {
	s := newStreamStats()
	c := s.open("192.0.2.1")
	atomicStore(&c.last, 1)
	s.sample(time.Now()) // the sampler refreshes the clock the byte counters stamp with
	s.addIn(10, c)
	if got := s.snapshot().TopClients[0].LastSeen; got < time.Now().Unix()-5 {
		t.Fatalf("last seen not refreshed by traffic: %d", got)
	}
}

func atomicStore(p *int64, v int64) { *p = v }

func TestWaitingNeverNegative(t *testing.T) {
	s := newStreamStats()
	s.waiting(1)
	s.waiting(1)
	if s.snapshot().Waiting != 2 {
		t.Fatal("waiting")
	}
	s.waiting(-1)
	s.waiting(-1)
	s.waiting(-1)
	if s.snapshot().Waiting != 0 {
		t.Fatal("never below zero")
	}
}

func TestStatsPersistRoundTrip(t *testing.T) {
	dir := t.TempDir()
	m := &Manager{Options: &Options{ConfigStore: dir, PersistStats: true}}
	inst := &ProxyRelayInstance{UUID: "rule-1", UseTCP: true, parent: m}
	m.Configs = []*ProxyRelayInstance{inst}
	st := inst.getStats()
	cs := st.open("192.0.2.9")
	st.addIn(100, cs)
	st.addOut(900, cs)
	st.close()
	st.recordHealth(true, time.Now())
	st.recordHealth(false, time.Now())
	if err := m.SaveStats(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, statsFileName))
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(filepath.Join(dir, statsFileName)); info.Mode().Perm() != 0600 {
		t.Fatalf("file mode %v", info.Mode())
	}
	for _, secret := range []string{"192.0.2.9"} {
		if contains(string(b), secret) {
			t.Fatalf("player addresses must not be written to disk: %s", b)
		}
	}
	// a new run
	m2 := &Manager{Options: &Options{ConfigStore: dir, PersistStats: true}}
	kept := m2.loadStatsFile()
	inst2 := &ProxyRelayInstance{UUID: "rule-1", UseTCP: true, parent: m2}
	inst2.getStats().restore(kept["rule-1"], time.Now())
	snap := inst2.getStats().snapshot()
	if snap.TotalConnections != 1 || snap.BytesIn != 100 || snap.BytesOut != 900 {
		t.Fatalf("totals not kept: %+v", snap)
	}
	if snap.Hours[23].BytesOut != 900 || snap.HealthChecks != 2 || snap.AnsweringPct != 50 || snap.PeakConcurrent != 1 {
		t.Fatalf("chart, answering history or peak not kept: %+v", snap)
	}
	if snap.UniqueClientsToday != 0 || len(snap.TopClients) != 0 {
		t.Fatalf("who is connected must start again: %+v", snap)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestStatsFileIgnoredWhenOffOrBroken(t *testing.T) {
	dir := t.TempDir()
	off := false
	m := &Manager{Options: &Options{ConfigStore: dir, PersistStats: true, StatsEnabled: func() bool { return off }}}
	inst := &ProxyRelayInstance{UUID: "r", parent: m}
	m.Configs = []*ProxyRelayInstance{inst}
	inst.getStats().open("192.0.2.1")
	if err := m.SaveStats(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, statsFileName)); err == nil {
		t.Fatal("nothing may be written while the statistics switch is off")
	}
	if err := os.WriteFile(filepath.Join(dir, statsFileName), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := m.loadStatsFile(); got != nil {
		t.Fatal("a broken file must be ignored")
	}
	// disabled persistence
	m3 := &Manager{Options: &Options{ConfigStore: dir}}
	if m3.loadStatsFile() != nil || m3.SaveStats() != nil {
		t.Fatal("persistence is opt-in")
	}
}

func TestRestoreDropsStaleHoursAndNegativeValues(t *testing.T) {
	s := newStreamStats()
	now := time.Now()
	cur := now.Unix() / 3600
	s.restore(&persistedStats{Total: -5, BytesIn: -1, Hours: []persistHour{
		{Hour: cur - 40, BytesIn: 99}, {Hour: cur + 3, BytesIn: 99}, {Hour: cur - 2, BytesIn: 5, Peak: 3},
	}, PeakDay: "1999-01-01", Peak: 9}, now)
	snap := s.snapshot()
	if snap.TotalConnections != 0 || snap.BytesIn != 0 {
		t.Fatalf("negative values must be clamped: %+v", snap)
	}
	if snap.PeakConcurrent != 0 {
		t.Fatal("an old peak day must not carry over")
	}
	var sum int64
	for _, h := range snap.Hours {
		sum += h.BytesIn
	}
	if sum != 5 || snap.Hours[21].Peak != 3 {
		t.Fatalf("only the hour inside the window may be restored: %+v", snap.Hours)
	}
}

func TestMergeStatsOfAGroup(t *testing.T) {
	mk := func(ip string, in, out int64, peak int64) StatsSnapshot {
		s := newStreamStats()
		for i := int64(0); i < peak; i++ {
			s.open(ip)
		}
		cs := s.open("192.0.2.77")
		s.addIn(in, cs)
		s.addOut(out, cs)
		return s.snapshot()
	}
	a, b := mk("192.0.2.1", 10, 100, 1), mk("192.0.2.2", 20, 200, 2)
	a.Backend, b.Backend = "up", "down"
	a.AnsweringPct, b.AnsweringPct = 100, 80
	m := MergeStats([]StatsSnapshot{a, b})
	if m.CurrentConnections != a.CurrentConnections+b.CurrentConnections || m.BytesIn != 30 || m.BytesOut != 300 {
		t.Fatalf("sums: %+v", m)
	}
	if m.PeakConcurrent != b.PeakConcurrent || m.Backend != "down" || m.AnsweringPct != 80 {
		t.Fatalf("peak/backend/answering: %+v", m)
	}
	if m.Hours[23].BytesOut != 300 {
		t.Fatalf("hours add up: %+v", m.Hours[23])
	}
	if len(m.TopClients) == 0 || m.TopClients[0].IP != "192.0.2.77" || m.TopClients[0].BytesIn != 30 {
		t.Fatalf("clients with the same address are one row: %+v", m.TopClients)
	}
	// the inputs are not changed
	if a.BytesIn != 10 || len(a.Hours) != 24 {
		t.Fatal("MergeStats changed its input")
	}
	if e := MergeStats(nil); e.AnsweringPct != -1 || e.Hours == nil {
		t.Fatalf("empty merge: %+v", e)
	}
}

func TestValheimGroupSharesOneID(t *testing.T) {
	m := &Manager{Options: &Options{DefaultTimeout: 10, ConfigStore: t.TempDir()}}
	rules, err := m.BuildGameRules("valheim", "", "", "vh.lan", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 3 || rules[0].GameGroup == "" || rules[0].GameGroup != rules[1].GameGroup || rules[1].GameGroup != rules[2].GameGroup {
		t.Fatalf("three ports, one group: %+v", rules)
	}
	single, _ := m.BuildGameRules("minecraft-java", "", "", "mc.lan", "", "")
	if single[0].GameGroup != "" {
		t.Fatal("a one-port game is not a group")
	}
	other, _ := m.BuildGameRules("valheim", "", "", "vh2.lan", "", "")
	if other[0].GameGroup == rules[0].GameGroup {
		t.Fatal("two Valheim servers must be two groups")
	}
}
