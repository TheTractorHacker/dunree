package dynamicproxy

/*
	ratelimit_burst.go

	Burst traffic analytics of the host level rate limit.

	Question answered: "how many requests does ONE visitor send within one second to this site?"
	(a page load is about 100 requests, so a burst of 30 gets 429s). The rate limiter already keeps one token
	bucket per (site, client IP); each bucket now also counts the requests of the current second and remembers
	the busiest second of the current 10 second slot. When a slot ends (the client's next request, the 10 second
	flush or the sweep of an idle bucket) that per client peak is handed to the site's aggregator, ONE call per
	client per slot, under a lock that is not on the per request path.

	Per site the aggregator keeps, per 10 second slot: the busiest second of any client (peak), the 95th and 99th
	percentile of the per client peaks, requests, clients, refusals (429) and dry run refusals, the clients that
	were refused, and the rate and burst in force. Closed slots are kept for one hour (360 records); every closed
	minute is folded into a 1 minute record kept for 24 hours (1440 records). Only slots with traffic are stored.

	Memory is bounded whatever the number of clients: the percentiles come from a fixed histogram (about 110
	bins, exact up to 32 requests per second, about 15% wide above), the aggregator never holds a client, and a
	bucket only gets a few more integers. At most 500 sites are tracked, at most 1800 records per site
	(about 80 KB in memory), stored as compact number arrays.

	Percentile numbers above 32 are the upper edge of their histogram bin (never lower than the truth, at most
	15% higher), and are never shown above the observed peak.
*/

import (
	"encoding/json"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	burstSlotSec    = 10
	burstHourSlots  = 360  //one hour of 10 second records
	burstDayRecords = 1440 //24 hours of 1 minute records
	burstMaxSites   = 500
	burstTable      = "ratelimit_burst"
	burstFormat     = 1
	burstExactBins  = 32
)

// burstEdges are the upper edges of the histogram bins above burstExactBins
var burstEdges = func() []uint32 {
	var e []uint32
	u := uint32(burstExactBins)
	for u < 1<<22 {
		n := uint32(math.Ceil(float64(u) * 1.15))
		if n <= u {
			n = u + 1
		}
		u = n
		e = append(e, u)
	}
	return e
}()

var burstBins = burstExactBins + len(burstEdges)

type burstHist struct {
	n     []uint32
	total uint32
}

func newBurstHist() *burstHist { return &burstHist{n: make([]uint32, burstBins)} }

func burstBinOf(v uint32) int {
	if v <= burstExactBins {
		if v == 0 {
			return 0
		}
		return int(v) - 1
	}
	i := sort.Search(len(burstEdges), func(i int) bool { return burstEdges[i] >= v })
	if i >= len(burstEdges) {
		i = len(burstEdges) - 1
	}
	return burstExactBins + i
}

func burstBinUpper(b int) uint32 {
	if b < burstExactBins {
		return uint32(b) + 1
	}
	return burstEdges[b-burstExactBins]
}

func (h *burstHist) add(v uint32) {
	h.n[burstBinOf(v)]++
	h.total++
}

func (h *burstHist) merge(o *burstHist) {
	for i, c := range o.n {
		h.n[i] += c
	}
	h.total += o.total
}

// percentile returns the value below which q (0..1) of the observations lie; never above max
func (h *burstHist) percentile(q float64, max uint32) uint32 {
	if h.total == 0 {
		return 0
	}
	rank := uint32(math.Ceil(q * float64(h.total)))
	if rank < 1 {
		rank = 1
	}
	var cum uint32
	for i, c := range h.n {
		cum += c
		if cum >= rank {
			v := burstBinUpper(i)
			if v > max {
				v = max
			}
			return v
		}
	}
	return max
}

// BurstRec is one record: a 10 second slot or a minute
type BurstRec struct {
	T       int64  `json:"t"`       //unix seconds of the start
	Peak    uint32 `json:"peak"`    //most requests ONE client sent within one second
	P95     uint32 `json:"p95"`     //95th percentile of the per client peaks
	P99     uint32 `json:"p99"`     //99th percentile
	Reqs    uint32 `json:"reqs"`    //requests that reached the limiter
	Clients uint32 `json:"clients"` //distinct clients seen
	Denied  uint32 `json:"denied"`  //requests refused with a 429
	Dry     uint32 `json:"dry"`     //requests a dry run would have refused (none was)
	Refused uint32 `json:"refused"` //distinct clients that hit the limit
	Rate    uint32 `json:"rate"`    //the limit in force at the time
	Burst   uint32 `json:"burst"`
}

func (r BurstRec) arr() [11]int64 {
	return [11]int64{r.T, int64(r.Peak), int64(r.P95), int64(r.P99), int64(r.Reqs), int64(r.Clients), int64(r.Denied), int64(r.Dry), int64(r.Refused), int64(r.Rate), int64(r.Burst)}
}

func burstRecFrom(a [11]int64) BurstRec {
	u := func(v int64) uint32 {
		if v < 0 {
			return 0
		}
		if v > math.MaxUint32 {
			return math.MaxUint32
		}
		return uint32(v)
	}
	return BurstRec{T: a[0], Peak: u(a[1]), P95: u(a[2]), P99: u(a[3]), Reqs: u(a[4]), Clients: u(a[5]), Denied: u(a[6]), Dry: u(a[7]), Refused: u(a[8]), Rate: u(a[9]), Burst: u(a[10])}
}

func addSat(a, b uint32) uint32 {
	if s := uint64(a) + uint64(b); s < math.MaxUint32 {
		return uint32(s)
	}
	return math.MaxUint32
}

// burstAcc accumulates one open slot or minute
type burstAcc struct {
	hist                                   *burstHist
	peak, reqs, clients, denied, dry, refd uint32
	touched                                bool
}

func newBurstAcc() *burstAcc { return &burstAcc{hist: newBurstHist()} }

func (a *burstAcc) rec(t int64, rate, burst int64) BurstRec {
	r := BurstRec{T: t, Peak: a.peak, Reqs: a.reqs, Clients: a.clients, Denied: a.denied, Dry: a.dry, Refused: a.refd, Rate: clampU32(rate), Burst: clampU32(burst)}
	r.P95 = a.hist.percentile(0.95, a.peak)
	r.P99 = a.hist.percentile(0.99, a.peak)
	return r
}

func clampU32(v int64) uint32 {
	if v < 0 {
		return 0
	}
	if v > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(v)
}

// siteBurst is the aggregator of one site
type siteBurst struct {
	host string
	mu   sync.Mutex

	rate, burst atomic.Int64
	dry         atomic.Bool
	exempt      atomic.Uint64 //requests that skipped the limit through an exemption since the proxy started

	refused map[string]*RefusedVisitor //visitors refused recently (mu), bounded by burstMaxRefused

	open     map[int64]*burstAcc //slot index -> accumulator (slots not closed yet, normally 1 or 2)
	closedTo int64               //slots below this are closed
	minIdx   int64               //minute index being accumulated, 0 = none
	minAcc   *burstAcc
	hour     []BurstRec
	day      []BurstRec
	dirty    bool
	missed   int //persists in a row in which the site was not in the rule list
}

func newSiteBurst(host string) *siteBurst {
	return &siteBurst{host: host, open: map[int64]*burstAcc{}}
}

func (s *siteBurst) setLimit(rate, burst int64, dry bool) {
	if burst <= 0 {
		burst = rate
	}
	if s.rate.Load() != rate {
		s.rate.Store(rate)
	}
	if s.burst.Load() != burst {
		s.burst.Store(burst)
	}
	if s.dry.Load() != dry {
		s.dry.Store(dry)
	}
}

func (s *siteBurst) accFor(slot int64) *burstAcc {
	if slot < s.closedTo {
		slot = s.closedTo
	}
	a := s.open[slot]
	if a == nil {
		a = newBurstAcc()
		s.open[slot] = a
	}
	return a
}

// client records the per client peak (requests in its busiest second) and request count of one slot
func (s *siteBurst) client(slot int64, peak, reqs uint32) {
	s.mu.Lock()
	a := s.accFor(slot)
	a.hist.add(peak)
	if peak > a.peak {
		a.peak = peak
	}
	a.reqs = addSat(a.reqs, reqs)
	a.clients++
	s.mu.Unlock()
}

// deny records one refused request; firstForClient says this client was not counted as refused in this slot yet
func (s *siteBurst) deny(slot int64, dry, firstForClient bool, ip string, nowSec int64) {
	s.mu.Lock()
	s.noteRefused(ip, nowSec, dry)
	a := s.accFor(slot)
	if dry {
		a.dry = addSat(a.dry, 1)
	} else {
		a.denied = addSat(a.denied, 1)
	}
	if firstForClient {
		a.refd = addSat(a.refd, 1)
	}
	s.mu.Unlock()
}

// closeBefore closes every slot below slot (its clients are in) and folds closed minutes
func (s *siteBurst) closeBefore(slot int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slot <= s.closedTo {
		return
	}
	var ids []int64
	for id := range s.open {
		if id < slot {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	rate, burst := s.rate.Load(), s.burst.Load()
	for _, id := range ids {
		a := s.open[id]
		delete(s.open, id)
		t := id * burstSlotSec
		s.hour = append(s.hour, a.rec(t, rate, burst))
		min := t / 60
		if s.minAcc != nil && s.minIdx != min {
			s.flushMinuteLocked(rate, burst)
		}
		if s.minAcc == nil {
			s.minAcc, s.minIdx = newBurstAcc(), min
		}
		m := s.minAcc
		m.hist.merge(a.hist)
		if a.peak > m.peak {
			m.peak = a.peak
		}
		m.reqs, m.denied, m.dry = addSat(m.reqs, a.reqs), addSat(m.denied, a.denied), addSat(m.dry, a.dry)
		m.clients = addSat(m.clients, a.clients)
		//distinct clients refused in a minute: the largest of its slots (a client refused in two slots is one client)
		if a.refd > m.refd {
			m.refd = a.refd
		}
		s.dirty = true
	}
	if len(s.hour) > burstHourSlots {
		s.hour = append([]BurstRec(nil), s.hour[len(s.hour)-burstHourSlots:]...)
	}
	s.closedTo = slot
	//a minute whose last slot is closed is finished
	if s.minAcc != nil && (slot*burstSlotSec)/60 != s.minIdx {
		s.flushMinuteLocked(rate, burst)
	}
}

func (s *siteBurst) flushMinuteLocked(rate, burst int64) {
	if s.minAcc == nil {
		return
	}
	s.day = append(s.day, s.minAcc.rec(s.minIdx*60, rate, burst))
	if len(s.day) > burstDayRecords {
		s.day = append([]BurstRec(nil), s.day[len(s.day)-burstDayRecords:]...)
	}
	s.minAcc, s.minIdx = nil, 0
	s.dirty = true
}

// snapshot returns copies of the stored records, newer than the cutoffs, plus the open minute so the chart is current
func (s *siteBurst) snapshot(now time.Time) (hour, day []BurstRec) {
	s.mu.Lock()
	defer s.mu.Unlock()
	hc, dc := now.Unix()-3600, now.Unix()-86400
	for _, r := range s.hour {
		if r.T >= hc {
			hour = append(hour, r)
		}
	}
	for _, r := range s.day {
		if r.T >= dc {
			day = append(day, r)
		}
	}
	if s.minAcc != nil && s.minIdx*60 >= dc {
		day = append(day, s.minAcc.rec(s.minIdx*60, s.rate.Load(), s.burst.Load()))
	}
	return
}

// burstSet is the set of aggregators of one rate limiter table
type burstSet struct {
	sites sync.Map //host -> *siteBurst
	count atomic.Int64
	store BurstStore
	smu   sync.Mutex //store access
	last  atomic.Int64
}

// BurstStore is the part of the system database the analytics need (*database.Database satisfies it)
type BurstStore interface {
	NewTable(tableName string) error
	Write(tableName string, key string, value interface{}) error
	Delete(tableName string, key string) error
	ListTable(tableName string) ([][][]byte, error)
}

func (b *burstSet) site(host string) *siteBurst {
	if v, ok := b.sites.Load(host); ok {
		return v.(*siteBurst)
	}
	if b.count.Load() >= burstMaxSites {
		return nil
	}
	v, loaded := b.sites.LoadOrStore(host, newSiteBurst(host))
	if !loaded {
		b.count.Add(1)
	}
	return v.(*siteBurst)
}

// ---- persistence -------------------------------------------------------------

type burstStored struct {
	V    int         `json:"v"`
	Hour [][11]int64 `json:"h"`
	Day  [][11]int64 `json:"d"`
}

func (s *siteBurst) encode() ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return nil, false
	}
	st := burstStored{V: burstFormat}
	for _, r := range s.hour {
		st.Hour = append(st.Hour, r.arr())
	}
	for _, r := range s.day {
		st.Day = append(st.Day, r.arr())
	}
	s.dirty = false
	raw, err := json.Marshal(st)
	if err != nil {
		return nil, false
	}
	return raw, true
}

// restore loads stored records; records older than their window or from the future (clock error) are dropped
func (s *siteBurst) restore(raw []byte, now time.Time) {
	var st burstStored
	if json.Unmarshal(raw, &st) != nil || st.V != burstFormat {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hour, s.day, s.minAcc, s.minIdx = nil, nil, nil, 0 //loading twice gives the same result
	hc, dc, fut := now.Unix()-3600, now.Unix()-86400, now.Unix()+3600
	for _, a := range st.Hour {
		if r := burstRecFrom(a); r.T >= hc && r.T <= fut {
			s.hour = append(s.hour, r)
		}
	}
	for _, a := range st.Day {
		if r := burstRecFrom(a); r.T >= dc && r.T <= fut {
			s.day = append(s.day, r)
		}
	}
	if len(s.hour) > burstHourSlots {
		s.hour = s.hour[len(s.hour)-burstHourSlots:]
	}
	if len(s.day) > burstDayRecords {
		s.day = s.day[len(s.day)-burstDayRecords:]
	}
	//new slots continue after the restored data
	if n := len(s.hour); n > 0 {
		s.closedTo = s.hour[n-1].T/burstSlotSec + 1
	}
	//the minute that was open at shutdown is not in the day list yet: rebuild it from the stored slots
	lastDay := int64(-1)
	if n := len(s.day); n > 0 {
		lastDay = s.day[n-1].T / 60
	}
	for _, r := range s.hour {
		min := r.T / 60
		if min <= lastDay {
			continue
		}
		if s.minAcc != nil && s.minIdx != min { //an older minute that never got closed
			s.flushMinuteLocked(int64(r.Rate), int64(r.Burst))
		}
		if s.minAcc == nil {
			s.minAcc, s.minIdx = newBurstAcc(), min
		}
		m := s.minAcc
		if r.Clients > 0 {
			m.hist.add(r.P95)
		}
		if r.Peak > m.peak {
			m.peak = r.Peak
		}
		m.reqs, m.denied, m.dry = addSat(m.reqs, r.Reqs), addSat(m.denied, r.Denied), addSat(m.dry, r.Dry)
		m.clients = addSat(m.clients, r.Clients)
		if r.Refused > m.refd {
			m.refd = r.Refused
		}
	}
}

// SetBurstStore connects the analytics to a database and loads what is stored
func (t *RequestCountPerIpTable) SetBurstStore(st BurstStore) {
	t.burst.smu.Lock()
	t.burst.store = st
	t.burst.smu.Unlock()
	if st == nil {
		return
	}
	st.NewTable(burstTable)
	rows, err := st.ListTable(burstTable)
	if err != nil {
		return
	}
	now := t.clock()
	for _, r := range rows {
		if len(r) < 2 {
			continue
		}
		if s := t.burst.site(string(r[0])); s != nil {
			s.restore(r[1], now)
		}
	}
}

// FlushBurst finishes the slots that ended, then writes changed sites to the database
func (t *RequestCountPerIpTable) FlushBurst(persist bool) {
	t.burstRoll()
	if persist {
		t.burstPersist(nil)
	}
}

// burstRoll finalises the finished slot of every bucket and closes the slots that ended
func (t *RequestCountPerIpTable) burstRoll() {
	now := t.clock()
	slot := now.Unix() / burstSlotSec
	t.table.Range(func(_, value interface{}) bool {
		b := value.(*tokenBucket)
		b.mu.Lock()
		if b.site != nil && b.slot != 0 && b.slot < slot {
			b.finishSlot()
		}
		b.mu.Unlock()
		return true
	})
	t.burst.sites.Range(func(_, v interface{}) bool {
		v.(*siteBurst).closeBefore(slot)
		return true
	})
}

// burstPersist writes the changed sites; keep (when not nil) lists the hosts that still exist, the others are deleted
func (t *RequestCountPerIpTable) burstPersist(keep map[string]bool) {
	t.burst.smu.Lock()
	defer t.burst.smu.Unlock()
	st := t.burst.store
	if st == nil {
		return
	}
	t.burst.sites.Range(func(k, v interface{}) bool {
		s := v.(*siteBurst)
		if keep != nil && keep[k.(string)] {
			s.mu.Lock()
			s.missed = 0
			s.mu.Unlock()
		}
		if keep != nil && !keep[k.(string)] {
			s.mu.Lock()
			s.missed++
			gone := s.missed >= 2
			s.mu.Unlock()
			if !gone {
				return true
			}
			st.Delete(burstTable, k.(string))
			t.burst.sites.Delete(k)
			t.burst.count.Add(-1)
			return true
		}
		if raw, ok := s.encode(); ok {
			st.Write(burstTable, s.host, json.RawMessage(raw))
		}
		return true
	})
}

// ForgetBurstExcept removes the analytics of sites that no longer exist (memory and database)
func (t *RequestCountPerIpTable) ForgetBurstExcept(keep map[string]bool) {
	t.burstPersist(keep)
	t.burst.smu.Lock()
	st := t.burst.store
	t.burst.smu.Unlock()
	if st == nil { //no store: still drop the memory
		t.burst.sites.Range(func(k, _ interface{}) bool {
			if !keep[k.(string)] {
				t.burst.sites.Delete(k)
				t.burst.count.Add(-1)
			}
			return true
		})
	}
}

// ---- query ---------------------------------------------------------------------

// BurstWindow is the summary of the last hour or the last 24 hours
type BurstWindow struct {
	Seconds    int64  `json:"seconds"`
	Peak       uint32 `json:"peak"`    //the most requests one visitor sent within one second
	PeakAt     int64  `json:"peakAt"`  //unix seconds of that record, 0 = no traffic
	Typical    uint32 `json:"typical"` //the 95th percentile of the visitors' busiest seconds (a typical page load)
	P99        uint32 `json:"p99"`
	Requests   uint64 `json:"requests"`
	Clients    uint64 `json:"clients"`
	Refused    uint64 `json:"refused"`         //requests answered with 429
	WouldBe    uint64 `json:"wouldBeRefused"`  //dry run: requests that would have got a 429
	Visitors   uint32 `json:"visitorsRefused"` //most visitors refused within one minute (hour: within 10 s)
	HasTraffic bool   `json:"hasTraffic"`
}

// BurstAdvice is a suggestion for the burst setting, never applied by itself
type BurstAdvice struct {
	State          string `json:"state"`                    //nodata | ok | raise
	SuggestedBurst uint32 `json:"suggestedBurst,omitempty"` //a round number with headroom above the busiest visitor
	Basis          uint32 `json:"basis,omitempty"`          //the peak the suggestion is based on
}

// BurstAnalytics is the answer of GET /api/proxy/ratelimit/analytics
type BurstAnalytics struct {
	Host        string      `json:"host"`
	Now         int64       `json:"now"`
	Enabled     bool        `json:"enabled"` //a rate limit is on for the site
	Tracked     bool        `json:"tracked"` //the proxy has measured this site since it started
	Rate        int64       `json:"rate"`
	Burst       int64       `json:"burst"` //effective burst (0 in the setting = same as the rate)
	DryRun      bool        `json:"dryRun"`
	Hour        []BurstRec  `json:"hour"`
	Day         []BurstRec  `json:"day"`
	HourSummary BurstWindow `json:"hourSummary"`
	DaySummary  BurstWindow `json:"daySummary"`
	Advice      BurstAdvice `json:"advice"`
	Exempt      uint64      `json:"exempt"` //requests that skipped the limit through an exemption since the proxy started
}

func summarize(recs []BurstRec, secs int64) BurstWindow {
	w := BurstWindow{Seconds: secs}
	type pw struct{ v, w uint32 }
	var ps []pw
	var tw uint64
	for _, r := range recs {
		if r.Peak > w.Peak {
			w.Peak, w.PeakAt = r.Peak, r.T
		}
		if r.P99 > w.P99 {
			w.P99 = r.P99
		}
		w.Requests += uint64(r.Reqs)
		w.Clients += uint64(r.Clients)
		w.Refused += uint64(r.Denied)
		w.WouldBe += uint64(r.Dry)
		if r.Refused > w.Visitors {
			w.Visitors = r.Refused
		}
		if r.Clients > 0 {
			ps = append(ps, pw{r.P95, r.Clients})
			tw += uint64(r.Clients)
		}
	}
	w.HasTraffic = w.Requests > 0
	//typical: the 95th percentile of the records' p95 values, each weighted by its clients
	if tw > 0 {
		sort.Slice(ps, func(i, j int) bool { return ps[i].v < ps[j].v })
		target := uint64(math.Ceil(0.95 * float64(tw)))
		var cum uint64
		for _, p := range ps {
			cum += uint64(p.w)
			if cum >= target {
				w.Typical = p.v
				break
			}
		}
	}
	return w
}

var burstNice = []uint32{10, 20, 30, 50, 75, 100, 150, 200, 300, 400, 500, 750, 1000, 1500, 2000, 3000, 5000, 10000}

// adviseBurst: the burst should be about 1.5 times the busiest visitor so a heavy page still loads, rounded up to a round number
func adviseBurst(peak uint32, burst int64, hasTraffic bool) BurstAdvice {
	if !hasTraffic {
		return BurstAdvice{State: "nodata"}
	}
	need := uint32(math.Ceil(float64(peak) * 1.5))
	if burst >= int64(need) {
		return BurstAdvice{State: "ok", Basis: peak}
	}
	sug := burstNice[len(burstNice)-1]
	for _, n := range burstNice {
		if n >= need {
			sug = n
			break
		}
	}
	if int64(sug) <= burst { //already at or above the round number
		return BurstAdvice{State: "ok", Basis: peak}
	}
	return BurstAdvice{State: "raise", SuggestedBurst: sug, Basis: peak}
}

// BurstAnalyticsFor answers for one site. rate, burst and dry are the settings in force now (the caller reads them from the rule).
func (t *RequestCountPerIpTable) BurstAnalyticsFor(host string, rate, burst int64, dry bool) BurstAnalytics {
	now := t.clock()
	if burst <= 0 {
		burst = rate
	}
	out := BurstAnalytics{Host: host, Now: now.Unix(), Rate: rate, Burst: burst, DryRun: dry, Hour: []BurstRec{}, Day: []BurstRec{}}
	if v, ok := t.burst.sites.Load(host); ok {
		s := v.(*siteBurst)
		out.Tracked = true
		out.Hour, out.Day = s.snapshot(now)
		if out.Hour == nil {
			out.Hour = []BurstRec{}
		}
		if out.Day == nil {
			out.Day = []BurstRec{}
		}
	}
	out.HourSummary = summarize(out.Hour, 3600)
	out.DaySummary = summarize(out.Day, 86400)
	basis := out.DaySummary
	out.Advice = adviseBurst(basis.Peak, burst, basis.HasTraffic)
	out.Exempt = t.ExemptCount(host)
	return out
}

// ---- visitors that were refused recently ------------------------------------------------

const (
	burstMaxRefused  = 200       //visitors remembered per site
	burstRefusedKeep = 24 * 3600 //seconds a refused visitor stays in the list
)

// RefusedVisitor is a visitor the rate limit refused (or, in dry run, would have refused) recently
type RefusedVisitor struct {
	IP    string `json:"ip"`
	Count uint64 `json:"count"`
	Last  int64  `json:"last"`  //unix seconds of the last refused request
	First int64  `json:"first"` //unix seconds of the first one still remembered
	Dry   bool   `json:"dryRun,omitempty"`
}

// noteRefused remembers a refused visitor (mu held). The list is bounded: when it is full the visitor that was
// refused longest ago is forgotten.
func (s *siteBurst) noteRefused(ip string, nowSec int64, dry bool) {
	if ip == "" {
		return
	}
	if s.refused == nil {
		s.refused = map[string]*RefusedVisitor{}
	}
	if v, ok := s.refused[ip]; ok {
		if nowSec-v.Last > burstRefusedKeep {
			v.Count, v.First = 0, nowSec
		}
		v.Count++
		v.Last, v.Dry = nowSec, dry
		return
	}
	if len(s.refused) >= burstMaxRefused {
		var oldest string
		var ot int64 = 1<<63 - 1
		for k, v := range s.refused {
			if v.Last < ot {
				oldest, ot = k, v.Last
			}
		}
		delete(s.refused, oldest)
	}
	s.refused[ip] = &RefusedVisitor{IP: ip, Count: 1, Last: nowSec, First: nowSec, Dry: dry}
}

// RefusedVisitors lists the visitors refused within the last 24 hours, most refused requests first
func (t *RequestCountPerIpTable) RefusedVisitors(host string) []RefusedVisitor {
	out := []RefusedVisitor{}
	v, ok := t.burst.sites.Load(host)
	if !ok {
		return out
	}
	s := v.(*siteBurst)
	now := t.clock().Unix()
	s.mu.Lock()
	for _, r := range s.refused {
		if now-r.Last <= burstRefusedKeep {
			out = append(out, *r)
		}
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Last > out[j].Last
	})
	return out
}

// ExemptCount is the number of requests of the site that skipped the limit through an exemption since the proxy started
func (t *RequestCountPerIpTable) ExemptCount(host string) uint64 {
	if v, ok := t.burst.sites.Load(host); ok {
		return v.(*siteBurst).exempt.Load()
	}
	return 0
}

func (t *RequestCountPerIpTable) countExempt(host string) {
	if s := t.burst.site(host); s != nil {
		s.exempt.Add(1)
	}
}
