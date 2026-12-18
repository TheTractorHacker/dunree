package streamproxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync/atomic"
	"time"
)

/*
	What is kept across restarts

	A small file next to the stream rules (ConfigStore/gamestats.json): totals, bytes, today's peak, the 24-hour chart and the
	answering history of every rule. The live graph (last 5 minutes), the player list and the "different players" count start
	again on purpose: they describe who is connected, and nobody is after a restart. Nothing is written while the statistics
	switch is off, and the file holds no player addresses.
*/

type persistedStats struct {
	Since    int64         `json:"since"`
	Total    int64         `json:"total"`
	BytesIn  int64         `json:"bytesIn"`
	BytesOut int64         `json:"bytesOut"`
	Peak     int64         `json:"peak"`
	PeakAt   int64         `json:"peakAt"`
	PeakDay  string        `json:"peakDay"`
	Hours    []persistHour `json:"hours"`
	Health   []healthPoint `json:"health"`
	LastDown int64         `json:"lastDown"`
}

type persistHour struct {
	Hour     int64 `json:"h"`
	Conns    int64 `json:"c"`
	BytesIn  int64 `json:"i"`
	BytesOut int64 `json:"o"`
	Peak     int64 `json:"p"`
}

type persistedFile struct {
	Version int                        `json:"version"`
	SavedAt int64                      `json:"savedAt"`
	Rules   map[string]*persistedStats `json:"rules"`
}

func (s *streamStats) export() *persistedStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := &persistedStats{
		Since: s.startedAt, Total: atomic.LoadInt64(&s.total), BytesIn: atomic.LoadInt64(&s.bytesIn), BytesOut: atomic.LoadInt64(&s.bytesOut),
		Peak: atomic.LoadInt64(&s.peak), PeakAt: atomic.LoadInt64(&s.peakAt), PeakDay: s.peakDay, LastDown: s.lastDown,
		Health: append([]healthPoint(nil), s.health...),
	}
	for i := range s.hrs {
		b := &s.hrs[i]
		if b.hour == 0 {
			continue
		}
		p.Hours = append(p.Hours, persistHour{Hour: b.hour, Conns: atomic.LoadInt64(&b.conns), BytesIn: atomic.LoadInt64(&b.bytesIn),
			BytesOut: atomic.LoadInt64(&b.bytesOut), Peak: atomic.LoadInt64(&b.peak)})
	}
	sort.Slice(p.Hours, func(i, j int) bool { return p.Hours[i].Hour < p.Hours[j].Hour })
	return p
}

// restore loads kept numbers into fresh counters. Old hours (more than 24 hours back) and a stale peak are dropped.
func (s *streamStats) restore(p *persistedStats, now time.Time) {
	if p == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.Since > 0 {
		s.startedAt = p.Since
	}
	atomic.StoreInt64(&s.total, nonNeg(p.Total))
	atomic.StoreInt64(&s.bytesIn, nonNeg(p.BytesIn))
	atomic.StoreInt64(&s.bytesOut, nonNeg(p.BytesOut))
	if p.PeakDay == today() {
		s.peakDay = p.PeakDay
		atomic.StoreInt64(&s.peak, nonNeg(p.Peak))
		atomic.StoreInt64(&s.peakAt, p.PeakAt)
	}
	cur := now.Unix() / 3600
	for _, h := range p.Hours {
		if h.Hour <= cur-hourSlots || h.Hour > cur {
			continue
		}
		b := &s.hrs[h.Hour%hourSlots]
		b.hour = h.Hour
		atomic.StoreInt64(&b.conns, nonNeg(h.Conns))
		atomic.StoreInt64(&b.bytesIn, nonNeg(h.BytesIn))
		atomic.StoreInt64(&b.bytesOut, nonNeg(h.BytesOut))
		atomic.StoreInt64(&b.peak, nonNeg(h.Peak))
	}
	s.rollHour(now)
	since := now.Unix() - 24*3600
	for _, hp := range p.Health {
		if hp.At >= since && hp.At <= now.Unix() {
			s.health = append(s.health, hp)
		}
	}
	if len(s.health) > healthKeep {
		s.health = s.health[len(s.health)-healthKeep:]
	}
	if p.LastDown >= since {
		s.lastDown = p.LastDown
	}
}

func nonNeg(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

func (m *Manager) statsPath() string { return filepath.Join(m.Options.ConfigStore, statsFileName) }

// loadStatsFile reads the kept numbers (nothing, quietly, when the file is missing or broken)
func (m *Manager) loadStatsFile() map[string]*persistedStats {
	if !m.Options.PersistStats {
		return nil
	}
	b, err := os.ReadFile(m.statsPath())
	if err != nil {
		return nil
	}
	var f persistedFile
	if json.Unmarshal(b, &f) != nil || f.Version != 1 {
		return nil
	}
	return f.Rules
}

// SaveStats writes the kept numbers (atomic: a temporary file, then a rename). It does nothing while statistics are off.
func (m *Manager) SaveStats() error {
	if m == nil || m.Options == nil || !m.Options.PersistStats || !m.statsEnabled() {
		return nil
	}
	f := persistedFile{Version: 1, SavedAt: time.Now().Unix(), Rules: map[string]*persistedStats{}}
	cfgs := append([]*ProxyRelayInstance(nil), m.Configs...)
	for _, c := range cfgs {
		if p := c.stats.Load(); p != nil {
			f.Rules[c.UUID] = p.export()
		}
	}
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	tmp := m.statsPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, m.statsPath())
}

// startStatsSaver saves every five minutes until Close
func (m *Manager) startStatsSaver() {
	if !m.Options.PersistStats {
		return
	}
	m.saverStop = make(chan struct{})
	go func(stop <-chan struct{}) {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if err := m.SaveStats(); err != nil {
					m.logf("Could not save the game server statistics", err)
				}
			}
		}
	}(m.saverStop)
}

// Close saves the statistics a last time and stops the saver
func (m *Manager) Close() {
	if m == nil {
		return
	}
	if m.saverStop != nil {
		close(m.saverStop)
		m.saverStop = nil
	}
	_ = m.SaveStats()
}

// MergeStats adds the statistics of the rules of one game server (a game that needs several ports) into one view
func MergeStats(parts []StatsSnapshot) StatsSnapshot {
	if len(parts) == 0 {
		return StatsSnapshot{Hours: []HourPoint{}, RateInSeries: []int64{}, RateOutSeries: []int64{}, TopClients: []TopClient{}, AnsweringPct: -1}
	}
	out := parts[0]
	out.RateInSeries = append([]int64{}, out.RateInSeries...)
	out.RateOutSeries = append([]int64{}, out.RateOutSeries...)
	out.Hours = append([]HourPoint{}, out.Hours...)
	clients := map[string]*TopClient{}
	addClients := func(list []TopClient) {
		for _, c := range list {
			if e, ok := clients[c.IP]; ok {
				e.Connections += c.Connections
				e.BytesIn += c.BytesIn
				e.BytesOut += c.BytesOut
				if c.LastSeen > e.LastSeen {
					e.LastSeen = c.LastSeen
				}
			} else {
				cc := c
				clients[c.IP] = &cc
			}
		}
	}
	addClients(out.TopClients)
	for _, p := range parts[1:] {
		out.Running = out.Running || p.Running
		out.CurrentConnections += p.CurrentConnections
		out.TotalConnections += p.TotalConnections
		out.BytesIn += p.BytesIn
		out.BytesOut += p.BytesOut
		out.RateIn += p.RateIn
		out.RateOut += p.RateOut
		out.Waiting += p.Waiting
		out.TodayBytesIn += p.TodayBytesIn
		out.TodayBytesOut += p.TodayBytesOut
		if p.PeakConcurrent > out.PeakConcurrent {
			out.PeakConcurrent, out.PeakAt = p.PeakConcurrent, p.PeakAt
		}
		if p.UniqueClientsToday > out.UniqueClientsToday { // the same players use every port: the largest count is the honest one
			out.UniqueClientsToday = p.UniqueClientsToday
		}
		out.UniqueCapped = out.UniqueCapped || p.UniqueCapped
		for i := range p.RateInSeries {
			if i < len(out.RateInSeries) {
				out.RateInSeries[i] += p.RateInSeries[i]
			}
		}
		for i := range p.RateOutSeries {
			if i < len(out.RateOutSeries) {
				out.RateOutSeries[i] += p.RateOutSeries[i]
			}
		}
		for i := range p.Hours {
			if i < len(out.Hours) {
				if p.Hours[i].Peak > out.Hours[i].Peak {
					out.Hours[i].Peak = p.Hours[i].Peak
				}
				out.Hours[i].Conns += p.Hours[i].Conns
				out.Hours[i].BytesIn += p.Hours[i].BytesIn
				out.Hours[i].BytesOut += p.Hours[i].BytesOut
			}
		}
		addClients(p.TopClients)
		// answering: the worst state of any port decides
		if p.Backend == "down" || (p.Backend == "unknown" && out.Backend == "up") {
			out.Backend = p.Backend
		}
		if p.AnsweringPct >= 0 && (out.AnsweringPct < 0 || p.AnsweringPct < out.AnsweringPct) {
			out.AnsweringPct = p.AnsweringPct
		}
		if p.LastDownAt > out.LastDownAt {
			out.LastDownAt = p.LastDownAt
		}
		if p.Since != 0 && (out.Since == 0 || p.Since < out.Since) {
			out.Since = p.Since
		}
		if out.Minecraft == nil {
			out.Minecraft = p.Minecraft
		}
	}
	out.TopClients = out.TopClients[:0]
	for _, c := range clients {
		out.TopClients = append(out.TopClients, *c)
	}
	sort.Slice(out.TopClients, func(i, j int) bool {
		a, b := out.TopClients[i], out.TopClients[j]
		if a.BytesIn+a.BytesOut != b.BytesIn+b.BytesOut {
			return a.BytesIn+a.BytesOut > b.BytesIn+b.BytesOut
		}
		return a.IP < b.IP
	})
	if len(out.TopClients) > topClientsShown {
		out.TopClients = out.TopClients[:topClientsShown]
	}
	return out
}
