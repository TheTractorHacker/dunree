package uptime

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheTractorHacker/dunree/mod/database/dbbolt"
)

// memStore is an in-memory Store with error and corruption injection
type memStore struct {
	mu       sync.Mutex
	data     map[string][]byte
	writes   int
	failW    bool
	failList bool
	lists    int
}

func (s *memStore) has(k string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.data[k]
	return ok
}
func (s *memStore) listCount() int { s.mu.Lock(); defer s.mu.Unlock(); return s.lists }

func newMemStore() *memStore { return &memStore{data: map[string][]byte{}} }

func (s *memStore) NewTable(string) error { return nil }
func (s *memStore) KeyExists(_ string, k string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.data[k]
	return ok
}
func (s *memStore) Read(_ string, k string, a interface{}) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	json.Unmarshal(s.data[k], &a) //like the real databases: a broken value is not reported
	return nil
}
func (s *memStore) Write(_ string, k string, v interface{}) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failW {
		return errors.New("disk full")
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	s.data[k] = b
	s.writes++
	return nil
}
func (s *memStore) Delete(_ string, k string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, k)
	return nil
}
func (s *memStore) ListTable(string) ([][][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lists++
	if s.failList {
		return nil, errors.New("list failed")
	}
	keys := make([]string, 0, len(s.data))
	for k := range s.data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([][][]byte, 0, len(keys))
	for _, k := range keys {
		out = append(out, [][]byte{[]byte(k), append([]byte(nil), s.data[k]...)})
	}
	return out, nil
}
func (s *memStore) keys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var k []string
	for key := range s.data {
		k = append(k, key)
	}
	sort.Strings(k)
	return k
}
func (s *memStore) set(k, v string) {
	s.mu.Lock()
	s.data[k] = []byte(v)
	s.mu.Unlock()
}

// clock is a settable test clock
type clock struct{ t atomic.Int64 }

func newClock(t time.Time) *clock    { c := &clock{}; c.t.Store(t.Unix()); return c }
func (c *clock) Now() time.Time      { return time.Unix(c.t.Load(), 0) }
func (c *clock) Set(t time.Time)     { c.t.Store(t.Unix()) }
func (c *clock) Add(d time.Duration) { c.t.Add(int64(d / time.Second)) }

func init() { maintainStartDelay = time.Hour }

var t0 = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

func testMonitor(t *testing.T, st Store, clk *clock, targets ...*Target) *Monitor {
	t.Helper()
	m, err := NewUptimeMonitor(&Config{Interval: 3600, MaxRecordsStore: 288, Store: st, RetentionDays: 90,
		FlushInterval: time.Hour, Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	for _, tg := range targets { //added after the start, so no real check of the .invalid hosts runs
		m.AddTargetToMonitor(tg)
	}
	return m
}

func tgt(id string) *Target {
	return &Target{ID: id, Name: "Name " + id, URL: "http://" + id + ".invalid", Protocol: "http"}
}

func rec(id string, ts time.Time, online bool, lat int64) Record {
	code := 200
	if !online {
		code = 0
	}
	return Record{Timestamp: ts.Unix(), ID: id, Name: "Name " + id, URL: "http://" + id + ".invalid", Protocol: "http", Online: online, StatusCode: code, Latency: lat}
}

func TestHistorySurvivesRestart(t *testing.T) {
	st, clk := newMemStore(), newClock(t0)
	m := testMonitor(t, st, clk, tgt("a"))
	for i := 0; i < 5; i++ {
		m.recordResult(rec("a", t0.Add(time.Duration(i-5)*5*time.Minute), i != 2, int64(10+i)))
	}
	m.Close() //the "service stop"

	m2 := testMonitor(t, st, clk, tgt("a"))
	got := m2.OnlineStatusLog["a"]
	if len(got) != 5 {
		t.Fatalf("restored %d records, want 5", len(got))
	}
	for i, r := range got {
		if r.Online != (i != 2) || r.Latency != int64(10+i) || r.Name != "Name a" || r.URL != "http://a.invalid" || r.StatusCode == 0 == r.Online {
			t.Fatalf("record %d differs after restart: %+v", i, *r)
		}
		if i > 0 && r.Timestamp <= got[i-1].Timestamp {
			t.Fatal("restored records are not in time order")
		}
	}
	//new checks continue the same day chunk instead of replacing it
	m2.recordResult(rec("a", t0, true, 1))
	m2.Close()
	m3 := testMonitor(t, st, clk, tgt("a"))
	if n := len(m3.OnlineStatusLog["a"]); n != 6 {
		t.Fatalf("after a second restart %d records, want 6", n)
	}
}

func TestRestoreSpansDaysAndIsBoundedByMax(t *testing.T) {
	st, clk := newMemStore(), newClock(t0)
	h := newHistory(st, 90, clk.Now, func(string, error) {})
	for i := 0; i < 600; i++ {
		h.append(rec("a", t0.Add(-time.Duration(600-i)*5*time.Minute), true, 1)) //50 hours: three UTC days
	}
	h.Flush()
	h2 := newHistory(st, 90, clk.Now, func(string, error) {})
	got := h2.loadRecent("a", 288)
	if len(got) != 288 || got[len(got)-1].Timestamp != t0.Add(-5*time.Minute).Unix() {
		t.Fatalf("got %d records, newest %d", len(got), got[len(got)-1].Timestamp)
	}
}

func TestWritesAreBatchedAndShutdownFlushes(t *testing.T) {
	st, clk := newMemStore(), newClock(t0)
	m := testMonitor(t, st, clk, tgt("a"), tgt("b"))
	for i := 0; i < 200; i++ {
		m.recordResult(rec("a", t0.Add(time.Duration(i)*time.Second), true, 5))
		m.recordResult(rec("b", t0.Add(time.Duration(i)*time.Second), true, 5))
	}
	if st.writes != 0 {
		t.Fatalf("%d database writes before the flush interval, want 0 (batched)", st.writes)
	}
	m.Close()
	if st.writes > 4 { //one day chunk and one info record per target
		t.Fatalf("%d writes for 400 checks, want at most 4", st.writes)
	}
	m2 := testMonitor(t, st, clk, tgt("a"))
	if len(m2.OnlineStatusLog["a"]) != 200 {
		t.Fatalf("shutdown flush lost checks: %d", len(m2.OnlineStatusLog["a"]))
	}
	w := st.writes
	m.Close() //a second close writes nothing new
	if st.writes != w {
		t.Fatal("Close is not idempotent")
	}
}

func TestPeriodicFlushRuns(t *testing.T) {
	st, clk := newMemStore(), newClock(t0)
	m, _ := NewUptimeMonitor(&Config{Interval: 3600, MaxRecordsStore: 10, Store: st, FlushInterval: 20 * time.Millisecond, Now: clk.Now})
	defer m.Close()
	m.AddTargetToMonitor(tgt("a"))
	m.recordResult(rec("a", t0, true, 1))
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(st.keys()) > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the flush ticker never wrote")
}

func day(t time.Time, back int) time.Time { return t.Add(-time.Duration(back) * 24 * time.Hour) }

func TestDownsampleAndRetentionMath(t *testing.T) {
	st, clk := newMemStore(), newClock(t0)
	var logs []string
	h := newHistory(st, 90, clk.Now, func(m string, e error) { logs = append(logs, m) })
	// 10 days ago, 12:00..12:55 every 5 min (12 checks in one hour): 9 up with 100ms, 3 down without answer
	base := day(t0, 10)
	for i := 0; i < 12; i++ {
		up := i%4 != 3
		lat := int64(100)
		if !up {
			lat = 0
		}
		h.append(rec("a", base.Add(time.Duration(i)*5*time.Minute), up, lat))
	}
	h.append(rec("a", day(t0, 100), true, 1)) // past the 90 day retention
	h.append(rec("a", day(t0, 1), true, 7))   // recent, stays at full resolution
	h.Flush()
	h.Maintain()

	keys := strings.Join(st.keys(), " ")
	if strings.Contains(keys, "d/a/"+day(t0, 100).Format("20060102")) || strings.Contains(keys, "d/a/"+base.Format("20060102")) {
		t.Fatalf("old day chunks still stored: %s", keys)
	}
	if !strings.Contains(keys, "d/a/"+day(t0, 1).Format("20060102")) || !strings.Contains(keys, "h/a/"+base.Format("200601")) {
		t.Fatalf("expected recent day chunk and hourly month chunk: %s", keys)
	}
	hours := h.Hourly("a", 0)
	if len(hours) != 2 {
		t.Fatalf("hourly series %+v, want the 10 day old hour and yesterday's", hours)
	}
	b := hours[0]
	if b.Hour != base.Unix() || b.Checks != 12 || b.Up != 9 || b.LatencySum != 900 || b.LatencyN != 9 {
		t.Fatalf("bucket math wrong: %+v", b)
	}
	// idempotent: a second pass changes nothing
	before := fmt.Sprint(st.keys())
	h.Maintain()
	if fmt.Sprint(st.keys()) != before || fmt.Sprint(h.Hourly("a", 0)) != fmt.Sprint(hours) {
		t.Fatal("Maintain is not idempotent")
	}
	// shortening the retention to 5 days removes the downsampled hour as well, never the recent day
	h.setRetention(5)
	h.Maintain()
	hours = h.Hourly("a", 0)
	if len(hours) != 1 || hours[0].Up != 1 {
		t.Fatalf("after retention 5: %+v", hours)
	}
	if strings.Contains(strings.Join(st.keys(), " "), "h/a/") {
		t.Fatalf("empty month chunk not removed: %v", st.keys())
	}
}

func TestRetentionWithinTheCutoffMonthKeepsNewerHours(t *testing.T) {
	st, clk := newMemStore(), newClock(t0)
	h := newHistory(st, 20, clk.Now, func(string, error) {})
	for _, back := range []int{30, 25, 15} { // 20 day retention: the first two go, the last stays
		h.append(rec("a", day(t0, back), true, 1))
	}
	h.Flush()
	h.Maintain()
	got := h.Hourly("a", 0)
	if len(got) != 1 || got[0].Hour != day(t0, 15).Unix()-day(t0, 15).Unix()%3600 {
		t.Fatalf("got %+v", got)
	}
}

func TestStorageStaysBounded(t *testing.T) {
	st, clk := newMemStore(), newClock(t0)
	h := newHistory(st, 30, clk.Now, func(string, error) {})
	// 200 days of 5 minute checks for one target, maintained once a day like a long running service
	start := day(t0, 200)
	var bytes int
	for d := 0; d < 200; d++ {
		now := start.Add(time.Duration(d) * 24 * time.Hour)
		clk.Set(now.Add(24 * time.Hour))
		for i := 0; i < 288; i++ {
			h.append(rec("a", now.Add(time.Duration(i)*5*time.Minute), true, 20))
		}
		h.Flush()
		h.Maintain()
		bytes = 0
		for _, k := range st.keys() {
			bytes += len(st.data[k])
		}
	}
	if len(st.keys()) > 7+3+1+1 { //7 full days (+today), up to two months of buckets, one info key
		t.Fatalf("%d keys after 200 days: %v", len(st.keys()), st.keys())
	}
	if bytes > 150*1024 {
		t.Fatalf("%d bytes after 200 days of checks, want a bounded size", bytes)
	}
}

func TestCorruptDataStartsFresh(t *testing.T) {
	st, clk := newMemStore(), newClock(t0)
	today := t0.Format("20060102")
	st.set("d/a/"+today, "{not json")
	st.set("m/a", `{"v":1,"name":`)
	st.set("h/a/"+t0.Format("200601"), "\x00\x01garbage")
	st.set("d/a/"+day(t0, 20).Format("20060102"), `{"v":99,"r":[]}`)
	st.set("weird-key", "x")
	st.set("d/a/20250101", `[1,2,3]`)

	var logs []string
	var mu sync.Mutex
	h := newHistory(st, 90, clk.Now, func(m string, e error) { mu.Lock(); logs = append(logs, m); mu.Unlock() })
	if got := h.loadRecent("a", 288); len(got) != 0 {
		t.Fatalf("restored %d records out of corrupt data", len(got))
	}
	h.append(rec("a", t0, true, 3))
	h.Maintain() //must not panic on the damaged chunks
	h.Flush()
	h.Stats(map[string]bool{"a": true})
	h.Hourly("a", 0)

	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(strings.Join(logs, "\n"), "damaged") {
		t.Fatalf("corruption was not logged: %v", logs)
	}
	var c struct{ R [][4]int64 }
	if err := json.Unmarshal(st.data["d/a/"+today], &c); err != nil || len(c.R) != 1 {
		t.Fatalf("damaged day chunk not replaced by fresh data: %s", st.data["d/a/"+today])
	}
	// and a whole monitor starts on top of it
	m := testMonitor(t, st, clk, tgt("a"))
	if len(m.OnlineStatusLog["a"]) != 1 {
		t.Fatalf("monitor restored %d records", len(m.OnlineStatusLog["a"]))
	}
}

func TestDatabaseErrorsDoNotStopTheMonitor(t *testing.T) {
	st, clk := newMemStore(), newClock(t0)
	st.failW = true
	var logs []string
	var mu sync.Mutex
	h := newHistory(st, 90, clk.Now, func(m string, e error) { mu.Lock(); logs = append(logs, m); mu.Unlock() })
	for i := 0; i < 50; i++ {
		h.append(rec("a", t0.Add(time.Duration(i)*time.Second), true, 1))
		if err := h.Flush(); err == nil {
			t.Fatal("expected the flush to report the failure")
		}
	}
	mu.Lock()
	n := len(logs)
	mu.Unlock()
	if n != 1 {
		t.Fatalf("the failure was logged %d times, want once per streak", n)
	}
	st.mu.Lock()
	st.failW = false
	st.mu.Unlock()
	if err := h.Flush(); err != nil {
		t.Fatal(err)
	}
	h2 := newHistory(st, 90, clk.Now, func(string, error) {})
	if got := h2.loadRecent("a", 288); len(got) != 50 {
		t.Fatalf("after recovery %d records stored, want all 50", len(got))
	}
	st.failList = true
	h.Maintain() //a failing list must not panic
	h.Stats(nil)
}

func TestFailingDatabaseCacheIsBounded(t *testing.T) {
	st, clk := newMemStore(), newClock(t0)
	st.failW = true
	h := newHistory(st, 90, clk.Now, func(string, error) {})
	for i := 0; i < maxCachedChunks*3; i++ { //10 targets, a new day chunk with every check
		h.append(rec(fmt.Sprintf("t%d", i%10), day(t0, i), true, 1))
	}
	h.mu.Lock()
	n, limit := len(h.chunks), h.cacheLimit()
	h.mu.Unlock()
	if n > limit {
		t.Fatalf("%d cached chunks, bound is %d", n, limit)
	}
}

func TestClockJumps(t *testing.T) {
	st, clk := newMemStore(), newClock(t0)
	m := testMonitor(t, st, clk, tgt("a"))
	m.recordResult(rec("a", t0, true, 1))
	m.recordResult(rec("a", t0.Add(-2*time.Hour), true, 1)) //the clock went back two hours
	l := m.OnlineStatusLog["a"]
	if l[1].Timestamp != l[0].Timestamp {
		t.Fatalf("a check after a backwards jump must not sort before the previous one: %d < %d", l[1].Timestamp, l[0].Timestamp)
	}
	m.Close()

	// stored checks dated far in the future (clock was wrong once) are ignored at load, not shown for years
	today := t0.Format("20060102")
	st.set("d/b/"+today, fmt.Sprintf(`{"v":1,"r":[[%d,1,200,5],[%d,1,200,5]]}`, t0.Add(-time.Hour).Unix(), t0.AddDate(3, 0, 0).Unix()))
	h := newHistory(st, 90, clk.Now, func(string, error) {})
	got := h.loadRecent("b", 10)
	if len(got) != 1 || got[0].Timestamp != t0.Add(-time.Hour).Unix() {
		t.Fatalf("future record not dropped: %+v", got)
	}

	// the clock is behind the stored data: retention must not delete anything
	st2 := newMemStore()
	h2 := newHistory(st2, 1, clk.Now, func(string, error) {})
	h2.append(rec("a", day(t0, 30), true, 1))
	h2.append(rec("a", t0.Add(2*time.Hour), true, 1)) //newer than the clock, within the slack
	h2.Flush()
	h2.Maintain()
	if !strings.Contains(strings.Join(st2.keys(), " "), "d/a/"+day(t0, 30).Format("20060102")) {
		t.Fatalf("retention ran while the clock was behind the data: %v", st2.keys())
	}
	// once the clock catches up it runs
	clk.Add(3 * time.Hour)
	h2.Maintain()
	if strings.Contains(strings.Join(st2.keys(), " "), day(t0, 30).Format("20060102")) {
		t.Fatalf("retention did not run after the clock caught up: %v", st2.keys())
	}
}

func TestRemovedTargetsKeepHistoryUntilCleanup(t *testing.T) {
	st, clk := newMemStore(), newClock(t0)
	m := testMonitor(t, st, clk, tgt("a"), tgt("old"))
	m.recordResult(rec("a", t0, true, 1))
	m.recordResult(rec("old", t0, true, 1))
	m.RemoveTargetFromMonitor("old")
	if _, ok := m.OnlineStatusLog["old"]; ok {
		t.Fatal("removed target still in memory")
	}
	if s := m.HistoryStats(); s.Targets != 2 || s.Orphans != 1 {
		t.Fatalf("stats %+v, want 2 targets with 1 orphan", s)
	}
	// the site comes back (rule re-enabled): its history is back too
	m.AddTargetToMonitor(tgt("old"))
	if len(m.OnlineStatusLog["old"]) != 1 {
		t.Fatal("history of a returning site was not restored")
	}
	m.RemoveTargetFromMonitor("old") // renamed or deleted for good
	n, err := m.CleanupOrphanedHistory()
	if err != nil || n != 1 {
		t.Fatalf("cleanup removed %d (%v), want 1", n, err)
	}
	for _, k := range st.keys() {
		if strings.Contains(k, "old") {
			t.Fatalf("history of the removed site is still stored: %s", k)
		}
	}
	if s := m.HistoryStats(); s.Targets != 1 || s.Orphans != 0 || s.Oldest != t0.Unix() {
		t.Fatalf("stats after cleanup %+v", s)
	}
}

func TestTargetIDsWithSlashes(t *testing.T) {
	for _, id := range []string{"a.example.com", "a.example.com/vdir/x", "weird/20260101"} {
		k := dayKey(id, t0.Unix())
		kind, got, date, ok := parseKey(k)
		if !ok || kind != "d" || got != id || date != "20261129" {
			t.Fatalf("parseKey(%q) = %v %v %v %v", k, kind, got, date, ok)
		}
	}
	if _, _, _, ok := parseKey("garbage"); ok {
		t.Fatal("garbage parsed")
	}
}

func TestConcurrentWritesRace(t *testing.T) {
	st, clk := newMemStore(), newClock(t0)
	m := testMonitor(t, st, clk, tgt("a"), tgt("b"), tgt("c"))
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			id := []string{"a", "b", "c"}[g%3]
			for i := 0; i < 200; i++ {
				m.recordResult(rec(id, t0.Add(time.Duration(i)*time.Second), i%3 != 0, int64(i)))
				switch i % 40 {
				case 10:
					m.Flush()
				case 20:
					m.hist.Maintain()
				case 30:
					m.LatestRecords()
					m.HistoryStats()
					m.HourlyHistory(id, 0)
				}
			}
		}(g)
	}
	wg.Wait()
	m.Close()
	stored := 0
	for _, k := range st.keys() {
		if strings.HasPrefix(k, "d/") {
			recs, _, err := decodeDay(st.data[k], clk.Now())
			if err != nil {
				t.Fatal(err)
			}
			stored += len(recs)
		}
	}
	if stored != 8*200 {
		t.Fatalf("%d checks stored, want %d (one per recorded check, none lost or doubled)", stored, 8*200)
	}
	m2 := testMonitor(t, st, clk, tgt("a"), tgt("b"), tgt("c"))
	for _, id := range []string{"a", "b", "c"} {
		if len(m2.OnlineStatusLog[id]) != 288 {
			t.Fatalf("%s restored %d records, want the newest 288", id, len(m2.OnlineStatusLog[id]))
		}
	}
}

func TestFirstFailedCheckAfterRestartStaysQuiet(t *testing.T) {
	st, clk := newMemStore(), newClock(t0)
	m := testMonitor(t, st, clk, tgt("a"))
	m.recordResult(rec("a", t0, true, 1))
	m.Close()
	var notified int32
	m2, _ := NewUptimeMonitor(&Config{Targets: []*Target{tgt("a")}, Interval: 3600, MaxRecordsStore: 288, Store: st, FlushInterval: time.Hour, Now: clk.Now,
		OnlineStateNotify: func(string, bool) { atomic.AddInt32(&notified, 1) }})
	defer m2.Close()
	time.Sleep(300 * time.Millisecond) //the initial check of the unreachable .invalid host
	if atomic.LoadInt32(&notified) != 0 {
		t.Fatal("the first failing check after a restart told the load balancer the target is down")
	}
}

func TestRealDatabaseRestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "sys.db")
	clk := newClock(t0)
	db, err := dbbolt.NewBoltDatabase(file)
	if err != nil {
		t.Fatal(err)
	}
	m := testMonitor(t, db, clk, tgt("a"))
	for i := 0; i < 20; i++ {
		m.recordResult(rec("a", t0.Add(time.Duration(i-20)*5*time.Minute), true, 9))
	}
	m.Close()
	db.Close()

	db2, err := dbbolt.NewBoltDatabase(file)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	m2 := testMonitor(t, db2, clk, tgt("a"))
	if got := len(m2.OnlineStatusLog["a"]); got != 20 {
		t.Fatalf("real database: %d records after reopen, want 20", got)
	}
	m2.hist.Maintain()
	if st := m2.HistoryStats(); st.Entries == 0 || st.Oldest == 0 {
		t.Fatalf("stats on the real database: %+v", st)
	}
	if n, err := m2.CleanupOrphanedHistory(); err != nil || n != 0 {
		t.Fatalf("cleanup on the real database: %d %v", n, err)
	}
}

func TestRetentionBounds(t *testing.T) {
	if !ValidRetention(1) || !ValidRetention(90) || !ValidRetention(3650) || ValidRetention(0) || ValidRetention(3651) || ValidRetention(-4) {
		t.Fatal("ValidRetention")
	}
	if clampRetention(0) != DefaultRetentionDays || clampRetention(99999) != MaxRetentionDays {
		t.Fatal("clampRetention")
	}
}

// a forward clock jump (wrong RTC at boot, NTP fixes it later) must not wipe the history
func TestForwardClockJumpDoesNotDeleteHistory(t *testing.T) {
	st, clk := newMemStore(), newClock(t0)
	h := newHistory(st, 90, clk.Now, func(string, error) {})
	for d := 0; d < 41; d++ {
		h.append(rec("a", day(t0, d), true, 5))
	}
	h.Flush()
	before := len(st.keys())
	h2 := newHistory(st, 90, clk.Now, func(string, error) {}) //restart
	clk.Add(100 * 24 * time.Hour)                             //wrong date at boot
	h2.Maintain()
	h2.setRetention(90)
	h2.Maintain()
	after := strings.Join(st.keys(), " ")
	//older days may be folded to hourly buckets, but nothing may be gone: both months and the newest day stay
	for _, want := range []string{"h/a/" + day(t0, 40).Format("200601"), "h/a/" + t0.Format("200601"), "d/a/" + t0.Format("20060102")} {
		if !strings.Contains(after, want) {
			t.Fatalf("a forward clock jump deleted history (%d keys before): missing %s in %s", before, want, after)
		}
	}
}

// the cache limit must never cost unsaved checks while the database is healthy
func TestCacheLimitKeepsUnsavedChecksWhileDatabaseIsHealthy(t *testing.T) {
	st, clk := newMemStore(), newClock(t0)
	var logs []string
	h := newHistory(st, 90, clk.Now, func(m string, e error) { logs = append(logs, m) })
	n := maxCachedChunks + 200
	for i := 0; i < n; i++ {
		h.append(rec(fmt.Sprintf("site%03d", i), t0, true, 1))
	}
	h.Flush()
	for _, l := range logs {
		if strings.Contains(l, "giving up") {
			t.Fatalf("unsaved checks were given up although the database works: %s", l)
		}
	}
	for i := 0; i < n; i++ {
		if !st.has("d/" + fmt.Sprintf("site%03d", i) + "/" + t0.Format("20060102")) {
			t.Fatalf("check of site%03d never reached the database", i)
		}
	}
}

func TestStatsAreCachedAndHourlyReadsOnlyItsTarget(t *testing.T) {
	st, clk := newMemStore(), newClock(t0)
	h := newHistory(st, 90, clk.Now, func(string, error) {})
	for i := 0; i < 20; i++ {
		h.append(rec(fmt.Sprintf("s%02d", i), day(t0, 1), true, 5))
	}
	h.Flush()
	a := h.Stats(nil)
	if a.Targets != 20 {
		t.Fatalf("stats %+v", a)
	}
	st.mu.Lock()
	st.lists = 0
	st.mu.Unlock()
	for i := 0; i < 5; i++ {
		h.Stats(nil)
	}
	if got := st.listCount(); got != 0 {
		t.Fatalf("Stats listed the whole table %d times within the cache window", got)
	}
	if hrs := h.Hourly("s03", 0); len(hrs) != 1 { //the first call builds the key index
		t.Fatalf("hourly %+v", hrs)
	}
	st.mu.Lock()
	st.lists = 0
	st.mu.Unlock()
	h.Hourly("s03", 0)
	h.Hourly("s07", 0)
	if got := st.listCount(); got != 0 {
		t.Fatalf("Hourly listed the whole table %d times", got)
	}
	h.Maintain() //invalidates the cache
	h.Stats(nil)
	if st.listCount() == 0 {
		t.Fatal("stats cache was not refreshed after Maintain")
	}
}

// the 5 minute check must not hold up the fast offline re-check: the check loop returns at once
func TestMasterCheckDoesNotBlockTheLoop(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-block }))
	defer srv.Close()
	defer close(block)
	st, clk := newMemStore(), newClock(t0)
	m := testMonitor(t, st, clk, &Target{ID: "slow", Name: "slow", URL: srv.URL, Protocol: "http"})
	start := time.Now()
	m.masterPingTargets()
	if d := time.Since(start); d > time.Second {
		t.Fatalf("masterPingTargets blocked for %s", d)
	}
}
