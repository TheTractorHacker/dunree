package dynamicproxy

import (
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"
)

type burstMemStore struct {
	mu   sync.Mutex
	data map[string][]byte
}

func newBurstMemStore() *burstMemStore         { return &burstMemStore{data: map[string][]byte{}} }
func (s *burstMemStore) NewTable(string) error { return nil }
func (s *burstMemStore) Write(_ string, k string, v interface{}) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.data[k] = b
	s.mu.Unlock()
	return nil
}
func (s *burstMemStore) Delete(_ string, k string) error {
	s.mu.Lock()
	delete(s.data, k)
	s.mu.Unlock()
	return nil
}
func (s *burstMemStore) ListTable(string) ([][][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := []string{}
	for k := range s.data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := [][][]byte{}
	for _, k := range keys {
		out = append(out, [][]byte{[]byte(k), append([]byte(nil), s.data[k]...)})
	}
	return out, nil
}

type burstClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *burstClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *burstClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func burstTable10() (*RequestCountPerIpTable, *burstClock) {
	clk := &burstClock{t: time.Unix(1_800_000_000, 0)} //divisible by 10
	return &RequestCountPerIpTable{now: clk.now}, clk
}

func TestBurstPageLoadPeakAndRefusals(t *testing.T) {
	tb, clk := burstTable10()
	allowed := 0
	for i := 0; i < 118; i++ { //one page load: 118 requests in one second, limit 30 / burst 30
		if tb.AllowObserved("site", "1.1.1.1", 30, 30, false) {
			allowed++
		}
	}
	if allowed != 30 {
		t.Fatalf("allowed %d, want 30", allowed)
	}
	clk.add(25 * time.Second)
	tb.burstRoll()
	a := tb.BurstAnalyticsFor("site", 30, 30, false)
	if len(a.Hour) != 1 {
		t.Fatalf("hour records %d, want 1", len(a.Hour))
	}
	r := a.Hour[0]
	if r.Peak != 118 || r.Reqs != 118 || r.Denied != 88 || r.Refused != 1 || r.Clients != 1 || r.Rate != 30 || r.Burst != 30 {
		t.Fatalf("record %+v", r)
	}
	if a.Advice.State != "raise" || a.Advice.SuggestedBurst != 200 {
		t.Fatalf("advice %+v, want raise to 200 (118 x 1.5 = 177)", a.Advice)
	}
	if a.HourSummary.Peak != 118 || a.HourSummary.Refused != 88 {
		t.Fatalf("summary %+v", a.HourSummary)
	}
}

func TestBurstDryRunIsCountedSeparately(t *testing.T) {
	tb, clk := burstTable10()
	for i := 0; i < 50; i++ {
		tb.AllowObserved("site", "2.2.2.2", 10, 10, true)
	}
	clk.add(30 * time.Second)
	tb.burstRoll()
	r := tb.BurstAnalyticsFor("site", 10, 10, true).Hour[0]
	if r.Denied != 0 || r.Dry != 40 || r.Refused != 1 {
		t.Fatalf("record %+v", r)
	}
}

func TestBurstPercentilesOfClients(t *testing.T) {
	tb, clk := burstTable10()
	//100 visitors: 94 load 5 requests, 5 load 20, 1 loads 90 (all in one second)
	for c := 0; c < 100; c++ {
		n := 5
		if c >= 94 {
			n = 20
		}
		if c == 99 {
			n = 90
		}
		for i := 0; i < n; i++ {
			tb.AllowObserved("site", fmt.Sprintf("10.0.0.%d", c), 1000, 1000, false)
		}
	}
	clk.add(20 * time.Second)
	tb.burstRoll()
	r := tb.BurstAnalyticsFor("site", 1000, 1000, false).Hour[0]
	if r.Peak != 90 || r.P95 != 20 || r.P99 != 90 && r.P99 != 20 || r.Clients != 100 {
		t.Fatalf("record %+v", r)
	}
	if r.P95 > r.P99 || r.P99 > r.Peak {
		t.Fatalf("percentiles out of order %+v", r)
	}
}

func TestBurstHistogramBinsAreOrderedAndExactLow(t *testing.T) {
	h := newBurstHist()
	for v := uint32(1); v <= 32; v++ {
		if burstBinUpper(burstBinOf(v)) != v {
			t.Fatalf("value %d not exact", v)
		}
	}
	prev := uint32(0)
	for b := 0; b < burstBins; b++ {
		u := burstBinUpper(b)
		if u <= prev {
			t.Fatalf("bin %d edge %d not above %d", b, u, prev)
		}
		prev = u
	}
	for _, v := range []uint32{33, 100, 118, 1000, 99999} {
		u := burstBinUpper(burstBinOf(v))
		if u < v || float64(u) > float64(v)*1.16+1 {
			t.Fatalf("value %d went to a bin with edge %d", v, u)
		}
	}
	h.add(118)
	if got := h.percentile(0.95, 118); got != 118 {
		t.Fatalf("percentile %d is not capped at the peak", got)
	}
}

func TestBurstMinuteRecordsAndRetention(t *testing.T) {
	tb, clk := burstTable10()
	for i := 0; i < 1600; i++ { //1600 minutes with traffic
		tb.AllowObserved("site", "3.3.3.3", 100, 100, false)
		clk.add(60 * time.Second)
		tb.burstRoll()
	}
	s, _ := tb.burst.sites.Load("site")
	sb := s.(*siteBurst)
	sb.mu.Lock()
	h, d := len(sb.hour), len(sb.day)
	sb.mu.Unlock()
	if h > burstHourSlots || d > burstDayRecords {
		t.Fatalf("records not capped: hour %d day %d", h, d)
	}
	if h != burstHourSlots || d < burstDayRecords-1 {
		t.Fatalf("unexpectedly few records: hour %d day %d", h, d)
	}
	a := tb.BurstAnalyticsFor("site", 100, 100, false)
	if len(a.Hour) > 361 || len(a.Day) > burstDayRecords+1 {
		t.Fatalf("answer too large: %d / %d", len(a.Hour), len(a.Day))
	}
}

func TestBurstMemoryBoundedWith100kClients(t *testing.T) {
	tb, clk := burstTable10()
	for i := 0; i < 100000; i++ {
		tb.AllowObserved("site", fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), 30, 30, false)
		if i%20000 == 19999 {
			clk.add(11 * time.Second)
		}
	}
	if n := tb.Len(); n > rateLimitMaxBuckets {
		t.Fatalf("%d buckets, cap %d", n, rateLimitMaxBuckets)
	}
	clk.add(30 * time.Second)
	tb.burstRoll()
	s, _ := tb.burst.sites.Load("site")
	sb := s.(*siteBurst)
	sb.mu.Lock()
	defer sb.mu.Unlock()
	if len(sb.open) != 0 || len(sb.hour) > 10 || sb.minAcc != nil && len(sb.minAcc.hist.n) != burstBins {
		t.Fatalf("aggregator grew: open %d hour %d", len(sb.open), len(sb.hour))
	}
	var clients uint32
	for _, r := range sb.hour {
		clients += r.Clients
	}
	if clients != 100000 {
		t.Fatalf("%d client observations, want 100000", clients)
	}
	if burstBins > 200 {
		t.Fatalf("%d histogram bins", burstBins)
	}
}

func TestBurstSiteCountIsCapped(t *testing.T) {
	tb, _ := burstTable10()
	for i := 0; i < burstMaxSites+50; i++ {
		tb.AllowObserved(fmt.Sprintf("s%d.example.com", i), "1.1.1.1", 10, 10, false)
	}
	if n := tb.burst.count.Load(); n != burstMaxSites {
		t.Fatalf("%d sites tracked, want %d", n, burstMaxSites)
	}
}

func TestBurstPersistenceRoundTrip(t *testing.T) {
	st := newBurstMemStore()
	tb, clk := burstTable10()
	tb.SetBurstStore(st)
	for i := 0; i < 70; i++ {
		tb.AllowObserved("site", "4.4.4.4", 20, 20, false)
	}
	clk.add(2 * time.Minute)
	tb.burstRoll()
	want := tb.BurstAnalyticsFor("site", 20, 20, false)
	if len(want.Hour) == 0 || len(want.Day) == 0 {
		t.Fatalf("nothing recorded: %+v", want)
	}
	tb.burstPersist(nil)
	if len(st.data["site"]) == 0 {
		t.Fatal("nothing written")
	}
	if len(st.data["site"]) > 4000 {
		t.Fatalf("stored record is %d bytes", len(st.data["site"]))
	}
	//a restart: a new table, same store and clock
	tb2 := &RequestCountPerIpTable{now: clk.now}
	tb2.SetBurstStore(st)
	got := tb2.BurstAnalyticsFor("site", 20, 20, false)
	if len(got.Hour) != len(want.Hour) || len(got.Day) != len(want.Day) || got.Hour[0] != want.Hour[0] || got.DaySummary.Peak != 70 {
		t.Fatalf("after restart %+v, want %+v", got, want)
	}
	//new traffic continues after the restored data and nothing is written when nothing changed
	n := len(st.data)
	tb2.burstPersist(nil)
	if len(st.data) != n {
		t.Fatal("unchanged site written again")
	}
	//a deleted site loses its history
	tb2.burstPersist(map[string]bool{"other": true})
	if _, ok := st.data["site"]; !ok {
		t.Fatal("history removed after one partial list")
	}
	tb2.burstPersist(map[string]bool{"other": true})
	if _, ok := st.data["site"]; ok {
		t.Fatal("history of a deleted site is still stored")
	}
}

func TestBurstRestoreDropsOldAndFutureRecords(t *testing.T) {
	st := newBurstMemStore()
	now := time.Unix(1_800_000_000, 0)
	old := burstStored{V: burstFormat, Hour: [][11]int64{{now.Unix() - 7200, 5}, {now.Unix() - 60, 7}, {now.Unix() + 86400, 9}}, Day: [][11]int64{{now.Unix() - 3*86400, 5}}}
	st.Write(burstTable, "site", old)
	tb := &RequestCountPerIpTable{now: func() time.Time { return now }}
	tb.SetBurstStore(st)
	a := tb.BurstAnalyticsFor("site", 10, 10, false)
	if len(a.Hour) != 1 || a.Hour[0].Peak != 7 || len(a.Day) != 1 || a.Day[0].Peak != 7 {
		t.Fatalf("%+v", a)
	}
	//garbage never panics
	st.data["bad"] = []byte("{not json")
	tb2 := &RequestCountPerIpTable{now: func() time.Time { return now }}
	tb2.SetBurstStore(st)
}

func TestBurstAdvice(t *testing.T) {
	cases := []struct {
		peak  uint32
		burst int64
		state string
		sug   uint32
	}{
		{0, 30, "nodata", 0},
		{118, 30, "raise", 200},
		{118, 300, "ok", 0},
		{10, 30, "ok", 0},
		{300, 200, "raise", 500},
		{99999, 30, "raise", 10000},
	}
	for _, c := range cases {
		a := adviseBurst(c.peak, c.burst, c.peak > 0)
		if a.State != c.state || a.SuggestedBurst != c.sug {
			t.Errorf("peak %d burst %d: %+v, want %s %d", c.peak, c.burst, a, c.state, c.sug)
		}
	}
}

func TestBurstSweepKeepsTheLastSlotOfIdleClients(t *testing.T) {
	tb, clk := burstTable10()
	for i := 0; i < 12; i++ {
		tb.AllowObserved("site", "5.5.5.5", 100, 100, false)
	}
	clk.add(15 * time.Second)
	tb.Sweep() //the idle bucket goes away, its numbers must not
	if tb.Len() != 0 {
		t.Fatal("bucket not swept")
	}
	clk.add(20 * time.Second)
	tb.burstRoll()
	if a := tb.BurstAnalyticsFor("site", 100, 100, false); len(a.Hour) != 1 || a.Hour[0].Peak != 12 {
		t.Fatalf("%+v", a.Hour)
	}
}

func TestBurstRaceFree(t *testing.T) {
	tb, clk := burstTable10()
	st := newBurstMemStore()
	tb.SetBurstStore(st)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				tb.AllowObserved(fmt.Sprintf("site%d", g%3), fmt.Sprintf("1.1.%d.%d", g, i%50), 20, 20, g%2 == 0)
				if i%400 == 0 {
					clk.add(7 * time.Second)
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			tb.burstRoll()
			tb.burstPersist(nil)
			tb.BurstAnalyticsFor("site0", 20, 20, false)
			tb.Sweep()
		}
	}()
	wg.Wait()
}

func TestBurstPlainAllowIsNotObserved(t *testing.T) {
	tb, clk := burstTable10()
	for i := 0; i < 10; i++ {
		tb.Allow("rule:x", "1.1.1.1", 5, 5)
	}
	clk.add(30 * time.Second)
	tb.burstRoll()
	if tb.burst.count.Load() != 0 {
		t.Fatal("path / ruleset limits must not create host analytics")
	}
}

func TestBurstPeakAcrossSecondBoundaryAndRestore(t *testing.T) {
	tb, clk := burstTable10()
	clk.add(900 * time.Millisecond)
	for i := 0; i < 106; i++ {
		tb.AllowObserved("site", "1.1.1.1", 1000, 1000, false)
		clk.add(2 * time.Millisecond)
	}
	clk.add(20 * time.Second)
	tb.burstRoll()
	if a := tb.BurstAnalyticsFor("site", 1000, 1000, false); a.HourSummary.Peak != 106 {
		t.Fatalf("peak %d, want 106", a.HourSummary.Peak)
	}
	//restoring twice gives the same records, and the open minute survives a restart
	st := newBurstMemStore()
	tb.SetBurstStore(st)
	tb.burstPersist(nil)
	tb2 := &RequestCountPerIpTable{now: tb.clock}
	tb2.SetBurstStore(st)
	tb2.SetBurstStore(st)
	a := tb2.BurstAnalyticsFor("site", 1000, 1000, false)
	if len(a.Hour) != 1 || a.DaySummary.Peak != 106 || a.DaySummary.Requests != 106 {
		t.Fatalf("%+v", a)
	}
}
