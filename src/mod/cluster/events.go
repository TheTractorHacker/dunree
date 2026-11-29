package cluster

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/TheTractorHacker/dunree/mod/secaudit"
)

// Event history of this node: failovers, sync results, nodes going silent.
// It is NOT the security audit log (mod/secaudit): that one is a tamper
// evident record of admin actions and the wrong place for noisy state edges.
//
// Events are recorded only while Dunree runs on this server and are node
// local: <conf>/.cluster/events.json is outside every snapshot root. Text is
// composed from fixed templates by the callers, never from raw peer input,
// and passes through the audit redaction anyway.

const (
	eventMax      = 200
	eventTextMax  = 200
	eventFlushGap = 10 * time.Second
	eventsFile    = "events.json"
)

// Event severities.
const (
	SevInfo  = "info"
	SevWarn  = "warn"
	SevError = "error"
)

// Event is one line of the history.
type Event struct {
	// Seq numbers the events in the order they were recorded. The page
	// pages by it, because many events can share one second.
	Seq  int64  `json:"seq,omitempty"`
	At   int64  `json:"at"`
	Kind string `json:"kind"`
	Sev  string `json:"sev"` // info, warn, error
	Text string `json:"text"`
	Node string `json:"node,omitempty"`
	// NodeID keys the up/down tracking of a follower (names can collide).
	NodeID string `json:"nodeId,omitempty"`
	Count  int    `json:"count,omitempty"` // an identical event repeated this often in a row
}

type eventLog struct {
	mu    sync.Mutex
	max   int
	buf   []Event // oldest first
	path  string
	dirty bool
	logf  func(string, ...any)
	now   func() time.Time
}

func newEventLog(path string, now func() time.Time, logf func(string, ...any)) *eventLog {
	l := &eventLog{max: eventMax, path: path, logf: logf, now: now}
	l.load()
	return l
}

func (l *eventLog) load() {
	b, err := os.ReadFile(l.path)
	if err != nil {
		return
	}
	var evs []Event
	if json.Unmarshal(b, &evs) != nil {
		l.logf("[cluster] the event history file is damaged and was ignored; it starts empty")
		return
	}
	if len(evs) > l.max {
		evs = evs[len(evs)-l.max:]
	}
	for i := range evs {
		evs[i] = cleanEvent(evs[i])
	}
	for i := range evs { // files from before Seq existed
		if evs[i].Seq == 0 {
			evs[i].Seq = int64(i + 1)
		}
	}
	l.buf = evs
}

func cleanEvent(e Event) Event {
	switch e.Sev {
	case SevInfo, SevWarn, SevError:
	default:
		e.Sev = SevInfo
	}
	e.Text = clipText(secaudit.RedactValue("text", e.Text), eventTextMax)
	e.Kind = clipText(e.Kind, 40)
	e.Node = clipText(e.Node, 64)
	e.NodeID = clipText(e.NodeID, 64)
	return e
}

func clipText(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func (l *eventLog) add(kind, sev, node, text string) { l.addID(kind, sev, "", node, text) }

func (l *eventLog) addID(kind, sev, id, node, text string) {
	e := cleanEvent(Event{At: l.now().Unix(), Kind: kind, Sev: sev, Node: node, NodeID: id, Text: text})
	l.mu.Lock()
	defer l.mu.Unlock()
	if n := len(l.buf); n > 0 {
		last := &l.buf[n-1]
		if last.Kind == e.Kind && last.Node == e.Node && last.NodeID == e.NodeID && last.Text == e.Text {
			if last.Count == 0 {
				last.Count = 1
			}
			last.Count++
			last.At = e.At
			l.dirty = true
			return
		}
	}
	e.Seq = 1
	if n := len(l.buf); n > 0 {
		e.Seq = l.buf[n-1].Seq + 1
	}
	l.buf = append(l.buf, e)
	if len(l.buf) > l.max {
		l.buf = append([]Event(nil), l.buf[len(l.buf)-l.max:]...)
	}
	l.dirty = true
}

// list returns up to limit events, newest first, older than before (unix
// seconds, 0 = no bound), and whether more exist.
func (l *eventLog) list(limit int, before int64) ([]Event, bool) {
	return l.listSeq(limit, before, 0)
}

// listSeq pages by sequence number: only events recorded before beforeSeq
// (0 = no bound), so events sharing a second are neither skipped nor repeated.
func (l *eventLog) listSeq(limit int, before, beforeSeq int64) ([]Event, bool) {
	if limit <= 0 || limit > eventMax {
		limit = 50
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Event, 0, limit)
	more := false
	for i := len(l.buf) - 1; i >= 0; i-- {
		e := l.buf[i]
		if before > 0 && e.At >= before {
			continue
		}
		if beforeSeq > 0 && e.Seq >= beforeSeq {
			continue
		}
		if len(out) == limit {
			more = true
			break
		}
		out = append(out, e)
	}
	return out, more
}

// lastOf returns the newest event of a kind.
func (l *eventLog) lastOf(kind string) (Event, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.buf) - 1; i >= 0; i-- {
		if l.buf[i].Kind == kind {
			return l.buf[i], true
		}
	}
	return Event{}, false
}

// flush writes the file (0600, atomic) when something changed.
func (l *eventLog) flush() {
	l.mu.Lock()
	if !l.dirty {
		l.mu.Unlock()
		return
	}
	b, err := json.Marshal(l.buf)
	l.dirty = false
	l.mu.Unlock()
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return
	}
	tmp := l.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		l.markDirty()
		return
	}
	if err := os.Rename(tmp, l.path); err != nil {
		os.Remove(tmp)
		l.markDirty()
	}
}

func (l *eventLog) markDirty() {
	l.mu.Lock()
	l.dirty = true
	l.mu.Unlock()
}

func (m *Manager) eventsPath() string {
	return filepath.Join(m.opt.ConfDir, StateDirName, eventsFile)
}

// Emit records one event. An identical event right after the previous one
// only raises its Count and time. text is a fixed sentence built by the
// caller. Safe to call from any goroutine and before Start.
func (m *Manager) Emit(kind, sev, node, text string) {
	if m == nil || m.events == nil {
		return
	}
	m.events.add(kind, sev, node, text)
}

// EmitNode records an event about one follower, keyed by its ID.
func (m *Manager) EmitNode(kind, sev, id, name, text string) {
	if m == nil || m.events == nil {
		return
	}
	m.events.addID(kind, sev, id, name, text)
}

// Events returns up to limit events, newest first, older than before.
func (m *Manager) Events(limit int, before int64) []Event {
	evs, _ := m.events.list(limit, before)
	return evs
}

// FlushEvents writes the history now (shutdown, tests).
func (m *Manager) FlushEvents() {
	if m != nil && m.events != nil {
		m.events.flush()
	}
}

// lastForNode returns the newest event of this node whose kind is in kinds.
func (l *eventLog) lastForNode(node string, kinds ...string) (Event, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.buf) - 1; i >= 0; i-- {
		e := l.buf[i]
		if e.NodeID != node && (e.NodeID != "" || e.Node != node) {
			continue
		}
		for _, k := range kinds {
			if e.Kind == k {
				return e, true
			}
		}
	}
	return Event{}, false
}
