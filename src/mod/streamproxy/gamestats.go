package streamproxy

import (
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TheTractorHacker/dunree/mod/adminallow"
)

/*
	Statistics of one stream rule (game server).

	Everything lives in memory and starts again from zero when Dunree restarts (the page says so). Nothing is
	collected while the "Statistics for game servers" switch in the statistics settings is off: the hot paths ask
	statsOn() first. Memory is bounded: at most maxUniqueClients addresses are remembered per day, at most
	maxTopClients of them with their own counters, and the rate history is a ring of seriesLen samples.
*/

const (
	seriesLen        = 60 // samples kept
	sampleSeconds    = 5  // one sample every 5 s: the graph covers 5 minutes
	maxUniqueClients = 10000
	maxTopClients    = 500
	topClientsShown  = 5
)

type clientStat struct {
	conns    int64
	bytesIn  int64 // client -> server
	bytesOut int64 // server -> client
	last     int64 // unix seconds
}

type streamStats struct {
	startedAt int64 // unix seconds, when counting began

	active   int64 // connections (TCP) and sessions (UDP) open now
	total    int64
	peak     int64
	bytesIn  int64
	bytesOut int64

	mu           sync.Mutex
	day          string
	unique       map[string]struct{}
	uniqueCapped bool
	top          map[string]*clientStat
	rateIn       [seriesLen]int64 // bytes per second, oldest first once full
	rateOut      [seriesLen]int64
	samples      int
	lastIn       int64
	lastOut      int64
	lastSampleAt time.Time
}

func newStreamStats() *streamStats {
	return &streamStats{startedAt: time.Now().Unix(), unique: map[string]struct{}{}, top: map[string]*clientStat{}}
}

func today() string { return time.Now().Format("2006-01-02") }

// open records a new connection/session from ip and returns its per-client counters (nil when the client table is full)
func (s *streamStats) open(ip string) *clientStat {
	n := atomic.AddInt64(&s.active, 1)
	atomic.AddInt64(&s.total, 1)
	for {
		p := atomic.LoadInt64(&s.peak)
		if n <= p || atomic.CompareAndSwapInt64(&s.peak, p, n) {
			break
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := today(); d != s.day {
		s.day = d
		s.unique = map[string]struct{}{}
		s.top = map[string]*clientStat{}
		s.uniqueCapped = false
	}
	if _, ok := s.unique[ip]; !ok {
		if len(s.unique) < maxUniqueClients {
			s.unique[ip] = struct{}{}
		} else {
			s.uniqueCapped = true
		}
	}
	cs, ok := s.top[ip]
	if !ok {
		if len(s.top) >= maxTopClients {
			return nil
		}
		cs = &clientStat{}
		s.top[ip] = cs
	}
	atomic.AddInt64(&cs.conns, 1)
	atomic.StoreInt64(&cs.last, time.Now().Unix())
	return cs
}

// close records the end of a connection/session
func (s *streamStats) close() {
	if atomic.AddInt64(&s.active, -1) < 0 {
		atomic.StoreInt64(&s.active, 0)
	}
}

func (s *streamStats) addIn(n int64, cs *clientStat) {
	atomic.AddInt64(&s.bytesIn, n)
	if cs != nil {
		atomic.AddInt64(&cs.bytesIn, n)
	}
}

func (s *streamStats) addOut(n int64, cs *clientStat) {
	atomic.AddInt64(&s.bytesOut, n)
	if cs != nil {
		atomic.AddInt64(&cs.bytesOut, n)
	}
}

// sample appends the byte rate since the last sample to the graph
func (s *streamStats) sample(now time.Time) {
	in, out := atomic.LoadInt64(&s.bytesIn), atomic.LoadInt64(&s.bytesOut)
	s.mu.Lock()
	defer s.mu.Unlock()
	secs := now.Sub(s.lastSampleAt).Seconds()
	if s.lastSampleAt.IsZero() || secs <= 0 {
		s.lastSampleAt, s.lastIn, s.lastOut = now, in, out
		return
	}
	ri, ro := int64(float64(in-s.lastIn)/secs), int64(float64(out-s.lastOut)/secs)
	if ri < 0 {
		ri = 0
	}
	if ro < 0 {
		ro = 0
	}
	if s.samples < seriesLen {
		s.rateIn[s.samples], s.rateOut[s.samples] = ri, ro
		s.samples++
	} else {
		copy(s.rateIn[:], s.rateIn[1:])
		copy(s.rateOut[:], s.rateOut[1:])
		s.rateIn[seriesLen-1], s.rateOut[seriesLen-1] = ri, ro
	}
	s.lastSampleAt, s.lastIn, s.lastOut = now, in, out
}

// TopClient is one row of the "busiest players" list
type TopClient struct {
	IP          string
	Connections int64
	BytesIn     int64
	BytesOut    int64
}

// StatsSnapshot is what the admin panel shows
type StatsSnapshot struct {
	Enabled            bool  // the statistics switch is on; false = nothing below is meaningful
	Running            bool  // the rule is forwarding now
	Since              int64 // counting began (unix seconds)
	SampleSeconds      int   // seconds between the points of the two series
	CurrentConnections int64 // TCP connections plus UDP sessions open now
	TotalConnections   int64 // since counting began
	BytesIn            int64 // players to server
	BytesOut           int64 // server to players
	RateIn             int64 // bytes per second, latest sample
	RateOut            int64
	RateInSeries       []int64
	RateOutSeries      []int64
	PeakConcurrent     int64
	UniqueClientsToday int
	UniqueCapped       bool // more addresses than are remembered; the number is a lower bound
	TopClients         []TopClient
	Backend            string // "up", "down" or "unknown" (UDP only rules cannot be probed)
	BackendCheckedAt   int64
	Minecraft          *MCStatus `json:",omitempty"`
}

func (s *streamStats) snapshot() StatsSnapshot {
	snap := StatsSnapshot{
		Since: s.startedAt, SampleSeconds: sampleSeconds,
		CurrentConnections: atomic.LoadInt64(&s.active), TotalConnections: atomic.LoadInt64(&s.total),
		BytesIn: atomic.LoadInt64(&s.bytesIn), BytesOut: atomic.LoadInt64(&s.bytesOut),
		PeakConcurrent: atomic.LoadInt64(&s.peak),
		RateInSeries:   []int64{}, RateOutSeries: []int64{}, TopClients: []TopClient{},
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	snap.RateInSeries = append(snap.RateInSeries, s.rateIn[:s.samples]...)
	snap.RateOutSeries = append(snap.RateOutSeries, s.rateOut[:s.samples]...)
	if s.samples > 0 {
		snap.RateIn, snap.RateOut = s.rateIn[s.samples-1], s.rateOut[s.samples-1]
	}
	if s.day == today() {
		snap.UniqueClientsToday = len(s.unique)
		snap.UniqueCapped = s.uniqueCapped
		for ip, cs := range s.top {
			snap.TopClients = append(snap.TopClients, TopClient{IP: ip, Connections: atomic.LoadInt64(&cs.conns),
				BytesIn: atomic.LoadInt64(&cs.bytesIn), BytesOut: atomic.LoadInt64(&cs.bytesOut)})
		}
		sort.Slice(snap.TopClients, func(i, j int) bool {
			a, b := snap.TopClients[i], snap.TopClients[j]
			if a.BytesIn+a.BytesOut != b.BytesIn+b.BytesOut {
				return a.BytesIn+a.BytesOut > b.BytesIn+b.BytesOut
			}
			return a.IP < b.IP
		})
		if len(snap.TopClients) > topClientsShown {
			snap.TopClients = snap.TopClients[:topClientsShown]
		}
	}
	return snap
}

// countingWriter counts what passes through, for the live byte counters of a TCP connection
type countingWriter struct {
	w  interface{ Write([]byte) (int, error) }
	fn func(int64)
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if n > 0 {
		c.fn(int64(n))
	}
	return n, err
}

/* instance helpers */

// statsOn reports whether statistics are collected right now (the statistics switch)
func (c *ProxyRelayInstance) statsOn() bool {
	if c.parent == nil {
		return false
	}
	return c.parent.statsEnabled()
}

// getStats returns the counters of this rule (created on first use)
func (c *ProxyRelayInstance) getStats() *streamStats {
	if p := c.stats.Load(); p != nil {
		return p
	}
	n := newStreamStats()
	if c.stats.CompareAndSwap(nil, n) {
		return n
	}
	return c.stats.Load()
}

// startSampler runs the graph sampler until done is closed
func (c *ProxyRelayInstance) startSampler(done <-chan struct{}) {
	go func() {
		t := time.NewTicker(sampleSeconds * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case now := <-t.C:
				if c.statsOn() {
					c.getStats().sample(now)
				}
			}
		}
	}()
}

// ResetStats starts the counters again from zero
func (c *ProxyRelayInstance) ResetStats() {
	c.stats.Store(newStreamStats())
}

// statsEnabled asks the owner of the manager whether the statistics switch is on (default: on)
func (m *Manager) statsEnabled() bool {
	if m == nil || m.Options == nil || m.Options.StatsEnabled == nil {
		return true
	}
	return m.Options.StatsEnabled()
}

// beginSampler starts the graph sampler of a rule that starts forwarding
func (c *ProxyRelayInstance) beginSampler() {
	c.probeMu.Lock()
	defer c.probeMu.Unlock()
	if c.statsDone == nil {
		c.statsDone = make(chan struct{})
		c.startSampler(c.statsDone)
	}
}

// endSampler stops the graph sampler (safe to call more than once)
func (c *ProxyRelayInstance) endSampler() {
	c.probeMu.Lock()
	defer c.probeMu.Unlock()
	if c.statsDone != nil {
		close(c.statsDone)
		c.statsDone = nil
	}
}

const backendCacheTTL = 10 * time.Second

// backendState probes the target with a plain TCP connect (a connect, nothing is sent), cached for a few seconds.
// A rule that only forwards UDP cannot be probed ("unknown").
func (c *ProxyRelayInstance) backendState() (string, int64) {
	c.probeMu.Lock()
	if c.backend != "" && time.Since(c.backendAt) < backendCacheTTL {
		b, at := c.backend, c.backendAt.Unix()
		c.probeMu.Unlock()
		return b, at
	}
	c.probeMu.Unlock()
	state := "unknown"
	if c.UseTCP {
		state = "down"
		if conn, err := net.DialTimeout("tcp", c.ProxyTargetAddr, 2*time.Second); err == nil {
			if !adminallow.DialBlocked("tcp", conn.RemoteAddr().String()) {
				state = "up"
			}
			conn.Close()
		}
	}
	c.probeMu.Lock()
	c.backend, c.backendAt = state, time.Now()
	at := c.backendAt.Unix()
	c.probeMu.Unlock()
	return state, at
}

// minecraftState returns the cached Minecraft answer, asking the server again when it is older than mcCacheTTL
func (c *ProxyRelayInstance) minecraftState() *MCStatus {
	c.probeMu.Lock()
	if c.mcCache != nil && time.Since(c.mcCachedAt) < mcCacheTTL {
		r := c.mcCache
		c.probeMu.Unlock()
		return r
	}
	c.probeMu.Unlock()
	r := ProbeMinecraft(c.ProxyTargetAddr, c.ProxyProtocolVersion, mcProbeTimeout)
	c.probeMu.Lock()
	c.mcCache, c.mcCachedAt = r, time.Now()
	c.probeMu.Unlock()
	return r
}

// Stats returns the statistics panel data. While the statistics switch is off it returns {Enabled:false} and touches nothing.
func (c *ProxyRelayInstance) Stats() StatsSnapshot {
	if !c.statsOn() {
		return StatsSnapshot{Enabled: false, Running: c.IsRunning(), RateInSeries: []int64{}, RateOutSeries: []int64{}, TopClients: []TopClient{}, SampleSeconds: sampleSeconds, Backend: "unknown"}
	}
	snap := c.getStats().snapshot()
	snap.Enabled = true
	snap.Running = c.IsRunning()
	snap.Backend, snap.BackendCheckedAt = c.backendState()
	if c.MCStatusPing && c.GameType == "minecraft-java" && c.UseTCP {
		snap.Minecraft = c.minecraftState()
	}
	return snap
}
