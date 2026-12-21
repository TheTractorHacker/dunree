package redirection

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

/*
	hits.go

	How often each redirect was used. One counter per rule and calendar day (local time), kept for 7 days, so the
	Redirection page can show "Hits 7 d". Counts live in memory and are written to <config dir>/../redirect_hits.json
	at most once a minute and when Flush is called, so a restart does not lose the week.
*/

const hitDays = 7

type hitTracker struct {
	mu    sync.Mutex
	days  map[string]map[int]int //rule key -> day number -> hits
	path  string
	dirty bool
	timer *time.Timer
}

func dayNumber(t time.Time) int {
	y, m, d := t.Date()
	return int(time.Date(y, m, d, 12, 0, 0, 0, time.UTC).Unix() / 86400)
}

func newHitTracker(configPath string) *hitTracker {
	h := &hitTracker{days: map[string]map[int]int{}}
	if configPath == "" {
		return h
	}
	h.path = filepath.Join(filepath.Dir(filepath.Clean(configPath)), "redirect_hits.json")
	if b, err := os.ReadFile(h.path); err == nil {
		var raw map[string]map[int]int
		if json.Unmarshal(b, &raw) == nil && raw != nil {
			h.days = raw
		}
	}
	return h
}

func (h *hitTracker) prune(today int) {
	for k, m := range h.days {
		for d := range m {
			if d <= today-hitDays {
				delete(m, d)
			}
		}
		if len(m) == 0 {
			delete(h.days, k)
		}
	}
}

// record counts one use of the rule
func (h *hitTracker) record(key string) {
	now := dayNumber(time.Now())
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.days[key]
	if m == nil {
		m = map[int]int{}
		h.days[key] = m
	}
	m[now]++
	h.dirty = true
	if h.path != "" && h.timer == nil {
		h.timer = time.AfterFunc(time.Minute, func() { h.flush() })
	}
}

// last7 is the number of uses in the last 7 days, today included
func (h *hitTracker) last7(key string) int {
	now := dayNumber(time.Now())
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for d, c := range h.days[key] {
		if d > now-hitDays && d <= now {
			n += c
		}
	}
	return n
}

func (h *hitTracker) forget(key string) {
	h.mu.Lock()
	delete(h.days, key)
	h.dirty = true
	h.mu.Unlock()
}

func (h *hitTracker) snapshot(key string) map[int]int {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[int]int{}
	for d, c := range h.days[key] {
		out[d] = c
	}
	return out
}

func (h *hitTracker) restore(key string, m map[int]int) {
	if len(m) == 0 {
		return
	}
	h.mu.Lock()
	h.days[key] = m
	h.dirty = true
	h.mu.Unlock()
}

func (h *hitTracker) flush() {
	h.mu.Lock()
	h.timer = nil
	if !h.dirty || h.path == "" {
		h.mu.Unlock()
		return
	}
	h.prune(dayNumber(time.Now()))
	b, err := json.Marshal(h.days)
	h.dirty = false
	h.mu.Unlock()
	if err == nil {
		os.WriteFile(h.path, b, 0o644)
	}
}

// Hits7 returns how many times the rule with this redirection address was used in the last 7 days
func (t *RuleTable) Hits7(redirectURL string) int {
	if t.hits == nil {
		return 0
	}
	return t.hits.last7(redirectURL)
}

// FlushHits writes the counters to disk now (used at shutdown and by tests)
func (t *RuleTable) FlushHits() {
	if t.hits != nil {
		t.hits.flush()
	}
}
