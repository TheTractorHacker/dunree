package uptime

/*
	history.go

	Persistent history of the uptime checks, so the graphs and percentages survive a restart or an upgrade.

	Layout in the system database (one table, JSON values, every key carries the target ID):

	  d/<id>/<yyyymmdd>   checks of one UTC day at full resolution   {"v":1,"r":[[ts,online,status,latencyMs],...]}
	  h/<id>/<yyyymm>     hourly buckets of one UTC month            {"v":1,"b":[[hour,checks,up,latencySum,latencyN],...]}
	  m/<id>              what the target was called                 {"v":1,"name":..,"url":..,"protocol":..,"last":ts}

	Writes are batched: a check only marks its day chunk dirty, Flush writes the dirty chunks (every
	FlushInterval, and on shutdown). Full resolution is kept for fullResDays days, older days are folded into
	hourly buckets, everything older than the retention period is deleted. The size per target is therefore
	bounded (about 10 KB per day for 5 minute checks, 30 bytes per hour), whatever the uptime of the process.
*/

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

var maintainStartDelay = 20 * time.Second //var for the tests

const (
	HistoryTable         = "uptime_history"
	DefaultRetentionDays = 90
	MinRetentionDays     = 1
	MaxRetentionDays     = 3650

	fullResDays       = 7                  //days kept check by check, older ones become hourly buckets
	defaultFlushEvery = 30 * time.Second   //batch window of the writes
	maintenanceEvery  = 6 * time.Hour      //downsampling + retention
	futureSlack       = 24 * time.Hour     //a stored check this far ahead of the clock is a clock error, not data
	clockSlack        = 5 * time.Minute    //the clock is "behind the data" when newer data than this exists
	maxCachedChunks   = 512                //minimum bound of the in-memory chunks, grows with the number of targets
	maxForwardStep    = 2 * 24 * time.Hour //how far one maintenance run may move ahead of the previous run / the newest data
	statsCacheTTL     = 30 * time.Second
	historyFormat     = 1
)

// Store is the part of the system database the history needs (*database.Database satisfies it)
type Store interface {
	NewTable(tableName string) error
	KeyExists(tableName string, key string) bool
	Read(tableName string, key string, assignee interface{}) error
	Write(tableName string, key string, value interface{}) error
	Delete(tableName string, key string) error
	ListTable(tableName string) ([][][]byte, error)
}

// HourBucket is the downsampled form of the checks of one hour
type HourBucket struct {
	Hour       int64 `json:"hour"` //unix time of the start of the hour
	Checks     int   `json:"checks"`
	Up         int   `json:"up"`
	LatencySum int64 `json:"latencySum"` //milliseconds, over LatencyN checks that got an answer
	LatencyN   int   `json:"latencyN"`
}

// HistoryStats describes what is stored (for the settings page)
type HistoryStats struct {
	Targets   int   `json:"targets"`
	Entries   int   `json:"entries"`
	Bytes     int64 `json:"bytes"`
	Oldest    int64 `json:"oldest"` //unix time of the oldest stored check, 0 = nothing stored
	Orphans   int   `json:"orphans"`
	Retention int   `json:"retentionDays"`
}

type dayChunk struct {
	recs  [][4]int64
	dirty bool
	ver   int
}

type metaRec struct {
	V        int    `json:"v"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	Protocol string `json:"protocol"`
	Last     int64  `json:"last"`
}

type history struct {
	store Store
	logf  func(msg string, err error)
	now   func() time.Time

	mu        sync.Mutex
	retention int
	chunks    map[string]*dayChunk
	meta      map[string]*metaRec
	metaDirty map[string]bool
	failing   bool //last flush failed (log once per streak)

	flushMu sync.Mutex //one flush or maintenance run at a time

	//clock-jump guard of Maintain (flushMu held): the maintenance time may only advance by the real time
	//that passed plus maxForwardStep, so a clock that jumped ahead costs at most that much history per run
	refSet  bool
	refWall time.Time //maintenance time of the previous run
	refReal time.Time //real (monotonic) time of the previous run

	//key index per target, so one target can be read without listing the whole table (built on first use)
	idxMu sync.Mutex
	idx   map[string]map[string]bool

	//cached result of the stats scan
	statsMu  sync.Mutex
	statsAt  time.Time
	statsTTL time.Duration
	stats    *statsScan
}

type statsScan struct {
	entries int
	bytes   int64
	oldest  int64
	ids     map[string]bool
}

func newHistory(store Store, retention int, now func() time.Time, logf func(string, error)) *history {
	h := &history{store: store, logf: logf, now: now, statsTTL: statsCacheTTL, chunks: map[string]*dayChunk{}, meta: map[string]*metaRec{}, metaDirty: map[string]bool{}}
	h.retention = clampRetention(retention)
	if err := store.NewTable(HistoryTable); err != nil {
		h.logf("Cannot create the uptime history table, history will not be saved", err)
	}
	return h
}

func clampRetention(d int) int {
	if d <= 0 {
		return DefaultRetentionDays
	}
	if d > MaxRetentionDays {
		return MaxRetentionDays
	}
	return d
}

// ValidRetention reports whether d is a retention a user may choose
func ValidRetention(d int) bool { return d >= MinRetentionDays && d <= MaxRetentionDays }

func dayKey(id string, ts int64) string {
	return "d/" + id + "/" + time.Unix(ts, 0).UTC().Format("20060102")
}
func monthKey(id string, ts int64) string {
	return "h/" + id + "/" + time.Unix(ts, 0).UTC().Format("200601")
}

// parseKey splits a key into kind ("d","h","m"), target id and the date part
func parseKey(k string) (kind, id, date string, ok bool) {
	if len(k) < 3 || k[1] != '/' {
		return "", "", "", false
	}
	kind = k[:1]
	rest := k[2:]
	switch kind {
	case "m":
		return kind, rest, "", rest != ""
	case "d", "h":
		i := strings.LastIndex(rest, "/")
		if i <= 0 || i == len(rest)-1 {
			return "", "", "", false
		}
		return kind, rest[:i], rest[i+1:], true
	}
	return "", "", "", false
}

// decodeDay parses a stored day chunk; records from the future are dropped
func decodeDay(raw []byte, now time.Time) (recs [][4]int64, dropped int, err error) {
	var c struct {
		V int        `json:"v"`
		R [][4]int64 `json:"r"`
	}
	if err = json.Unmarshal(raw, &c); err != nil {
		return nil, 0, err
	}
	if c.V != historyFormat {
		return nil, 0, fmt.Errorf("unknown history format %d", c.V)
	}
	limit := now.Add(futureSlack).Unix()
	for _, r := range c.R {
		if r[0] > limit || r[0] <= 0 {
			dropped++
			continue
		}
		recs = append(recs, r)
	}
	sort.SliceStable(recs, func(i, j int) bool { return recs[i][0] < recs[j][0] })
	return recs, dropped, nil
}

func encodeDay(recs [][4]int64) ([]byte, error) {
	return json.Marshal(struct {
		V int        `json:"v"`
		R [][4]int64 `json:"r"`
	}{historyFormat, recs})
}

func decodeMonth(raw []byte) (map[int64]HourBucket, error) {
	var c struct {
		V int        `json:"v"`
		B [][5]int64 `json:"b"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	if c.V != historyFormat {
		return nil, fmt.Errorf("unknown history format %d", c.V)
	}
	out := make(map[int64]HourBucket, len(c.B))
	for _, b := range c.B {
		out[b[0]] = HourBucket{Hour: b[0], Checks: int(b[1]), Up: int(b[2]), LatencySum: b[3], LatencyN: int(b[4])}
	}
	return out, nil
}

func encodeMonth(m map[int64]HourBucket) ([]byte, error) {
	list := make([]HourBucket, 0, len(m))
	for _, b := range m {
		list = append(list, b)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Hour < list[j].Hour })
	rows := make([][5]int64, len(list))
	for i, b := range list {
		rows[i] = [5]int64{b.Hour, int64(b.Checks), int64(b.Up), b.LatencySum, int64(b.LatencyN)}
	}
	return json.Marshal(struct {
		V int        `json:"v"`
		B [][5]int64 `json:"b"`
	}{historyFormat, rows})
}

// readRaw reads one key. Database.Read hides a missing key and a broken value alike, so this tells
// them apart: (nil,false) = no such key, (raw,true) = the stored bytes, which may be corrupt
func (h *history) readRaw(key string) ([]byte, bool) {
	if !h.store.KeyExists(HistoryTable, key) {
		return nil, false
	}
	var raw json.RawMessage
	if err := h.store.Read(HistoryTable, key, &raw); err != nil {
		h.logf("Cannot read uptime history "+key, err)
		return nil, true
	}
	return []byte(raw), true
}

// chunk returns the cached day chunk, loading it from the database first (h.mu held)
func (h *history) chunk(key string) *dayChunk {
	if c, ok := h.chunks[key]; ok {
		return c
	}
	c := &dayChunk{}
	if raw, found := h.readRaw(key); found {
		recs, dropped, err := decodeDay(raw, h.now())
		if err != nil {
			h.logf("Stored uptime history "+key+" is damaged, starting this day fresh", err)
			c.dirty = true //overwrite the damaged value with what is recorded from now on
		} else {
			c.recs = recs
			if dropped > 0 {
				h.logf(fmt.Sprintf("Dropped %d uptime checks of %s that were dated in the future (clock error)", dropped, key), nil)
			}
		}
	}
	h.chunks[key] = c
	h.evictLocked()
	return c
}

// cacheLimit is the chunk count above which the cache is trimmed: a few days per target plus a base
func (h *history) cacheLimit() int { return maxCachedChunks + 3*len(h.meta) }

// evictLocked trims the cache: clean chunks of old days go first. Unsaved (dirty) chunks are only given
// up (logged) while the database is failing, so memory stays bounded; with a healthy database append()
// flushes instead and nothing unsaved is ever dropped.
func (h *history) evictLocked() {
	limit := h.cacheLimit()
	if len(h.chunks) <= limit {
		return
	}
	keys := make([]string, 0, len(h.chunks))
	for k := range h.chunks {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { //clean first, then by date part of the key (oldest first)
		ci, cj := h.chunks[keys[i]], h.chunks[keys[j]]
		if ci.dirty != cj.dirty {
			return !ci.dirty
		}
		return keys[i][strings.LastIndex(keys[i], "/"):] < keys[j][strings.LastIndex(keys[j], "/"):]
	})
	for _, k := range keys {
		if len(h.chunks) <= limit/2 {
			break
		}
		if h.chunks[k].dirty {
			if !h.failing {
				break //healthy database: the unsaved chunks are written by the next flush, never dropped
			}
			h.logf("Uptime history is not being saved, giving up unsaved checks of "+k, nil)
		}
		delete(h.chunks, k)
	}
}

// append stores one check in memory, the next Flush writes it
func (h *history) append(rec Record) {
	h.appendLocked(rec)
	h.mu.Lock()
	over := len(h.chunks) > h.cacheLimit()
	h.mu.Unlock()
	if over { //write what is unsaved now instead of losing it; only if that fails may the cache give it up
		h.Flush()
		h.mu.Lock()
		h.evictLocked()
		h.mu.Unlock()
	}
}

func (h *history) appendLocked(rec Record) {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := h.chunk(dayKey(rec.ID, rec.Timestamp))
	on := int64(0)
	if rec.Online {
		on = 1
	}
	c.recs = append(c.recs, [4]int64{rec.Timestamp, on, int64(rec.StatusCode), rec.Latency})
	c.dirty = true
	c.ver++
	m := h.meta[rec.ID]
	if m == nil || m.Name != rec.Name || m.URL != rec.URL || m.Protocol != rec.Protocol {
		h.meta[rec.ID] = &metaRec{V: historyFormat, Name: rec.Name, URL: rec.URL, Protocol: rec.Protocol, Last: rec.Timestamp}
		h.metaDirty[rec.ID] = true
	} else if rec.Timestamp > m.Last {
		m.Last = rec.Timestamp
		h.metaDirty[rec.ID] = true
	}
}

// loadMeta returns what is stored about the target (nil if nothing)
func (h *history) loadMeta(id string) *metaRec {
	h.mu.Lock()
	defer h.mu.Unlock()
	if m, ok := h.meta[id]; ok {
		return m
	}
	raw, found := h.readRaw("m/" + id)
	if !found {
		return nil
	}
	var m metaRec
	if err := json.Unmarshal(raw, &m); err != nil || m.V != historyFormat {
		h.logf("Stored uptime history info of "+id+" is damaged, ignoring it", err)
		return nil
	}
	h.meta[id] = &m
	return &m
}

// loadRecent returns the newest max checks of a target (oldest first), looking back through the full
// resolution days. The chunks of today and yesterday stay cached so new checks continue them.
func (h *history) loadRecent(id string, max int) []Record {
	if max <= 0 {
		return nil
	}
	now := h.now()
	meta := h.loadMeta(id)
	var out []Record
	h.mu.Lock()
	defer h.mu.Unlock()
	for d := 0; d <= fullResDays && len(out) < max; d++ {
		ts := now.Add(-time.Duration(d) * 24 * time.Hour).Unix()
		key := dayKey(id, ts)
		var c *dayChunk
		if d <= 1 {
			c = h.chunk(key)
		} else {
			raw, found := h.readRaw(key)
			if !found {
				continue
			}
			recs, _, err := decodeDay(raw, now)
			if err != nil {
				h.logf("Stored uptime history "+key+" is damaged, skipping it", err)
				continue
			}
			c = &dayChunk{recs: recs}
		}
		part := make([]Record, 0, len(c.recs))
		for _, r := range c.recs {
			rec := Record{Timestamp: r[0], ID: id, Online: r[1] == 1, StatusCode: int(r[2]), Latency: r[3]}
			if meta != nil {
				rec.Name, rec.URL, rec.Protocol = meta.Name, meta.URL, meta.Protocol
			}
			part = append(part, rec)
		}
		out = append(part, out...)
	}
	if len(out) > max {
		out = out[len(out)-max:]
	}
	return out
}

// Flush writes every dirty chunk. A failing database is logged once per streak and retried next time.
func (h *history) Flush() error {
	h.flushMu.Lock()
	defer h.flushMu.Unlock()
	return h.flushLocked()
}

func (h *history) flushLocked() error {
	type job struct {
		key  string
		raw  []byte
		ver  int
		meta bool
	}
	var jobs []job
	h.mu.Lock()
	for k, c := range h.chunks {
		if !c.dirty {
			continue
		}
		raw, err := encodeDay(c.recs)
		if err != nil {
			continue
		}
		jobs = append(jobs, job{key: k, raw: raw, ver: c.ver})
	}
	for id := range h.metaDirty {
		if raw, err := json.Marshal(h.meta[id]); err == nil {
			jobs = append(jobs, job{key: "m/" + id, raw: raw, meta: true})
		}
	}
	h.mu.Unlock()

	var firstErr error
	written := map[string]int{}
	for _, j := range jobs {
		var v interface{} = json.RawMessage(j.raw)
		if err := h.store.Write(HistoryTable, j.key, v); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		written[j.key] = j.ver
		h.idxAdd(j.key)
	}

	h.mu.Lock()
	for _, j := range jobs {
		ver, ok := written[j.key]
		if !ok {
			continue
		}
		if j.meta {
			delete(h.metaDirty, strings.TrimPrefix(j.key, "m/"))
		} else if c := h.chunks[j.key]; c != nil && c.ver == ver {
			c.dirty = false
		}
	}
	//forget clean chunks of days that no new check can land in
	today := h.now().UTC().Format("20060102")
	yesterday := h.now().Add(-24 * time.Hour).UTC().Format("20060102")
	for k, c := range h.chunks {
		if c.dirty {
			continue
		}
		if d := k[strings.LastIndex(k, "/")+1:]; d != today && d != yesterday {
			delete(h.chunks, k)
		}
	}
	if firstErr != nil && !h.failing {
		h.failing = true
		h.logf("Cannot save the uptime history, will retry", firstErr)
	} else if firstErr == nil && h.failing {
		h.failing = false
		h.logf("Uptime history is being saved again", nil)
	}
	h.mu.Unlock()
	return firstErr
}

func (h *history) setRetention(d int) {
	h.mu.Lock()
	h.retention = clampRetention(d)
	h.mu.Unlock()
}

func (h *history) getRetention() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.retention
}

type storedEntry struct {
	key, kind, id, date string
	raw                 []byte
}

func (h *history) list() []storedEntry {
	rows, err := h.store.ListTable(HistoryTable)
	if err != nil {
		h.logf("Cannot list the uptime history", err)
		return nil
	}
	out := make([]storedEntry, 0, len(rows))
	for _, r := range rows {
		if len(r) < 2 {
			continue
		}
		k := string(r[0])
		kind, id, date, ok := parseKey(k)
		if !ok {
			continue
		}
		out = append(out, storedEntry{key: k, kind: kind, id: id, date: date, raw: r[1]})
	}
	return out
}

func hourBuckets(recs [][4]int64) map[int64]HourBucket {
	out := map[int64]HourBucket{}
	for _, r := range recs {
		hr := r[0] - r[0]%3600
		b := out[hr]
		b.Hour = hr
		b.Checks++
		if r[1] == 1 {
			b.Up++
		}
		if r[2] != 0 { //an answer was received, so its latency is meaningful
			b.LatencySum += r[3]
			b.LatencyN++
		}
		out[hr] = b
	}
	return out
}

func (h *history) idxAdd(key string) {
	h.idxMu.Lock()
	defer h.idxMu.Unlock()
	if h.idx == nil {
		return
	}
	if _, id, _, ok := parseKey(key); ok {
		if h.idx[id] == nil {
			h.idx[id] = map[string]bool{}
		}
		h.idx[id][key] = true
	}
}

func (h *history) idxDel(key string) {
	h.idxMu.Lock()
	defer h.idxMu.Unlock()
	if h.idx == nil {
		return
	}
	if _, id, _, ok := parseKey(key); ok {
		delete(h.idx[id], key)
		if len(h.idx[id]) == 0 {
			delete(h.idx, id)
		}
	}
}

// idxKeys returns the stored keys of one target, building the index on first use (flushMu held, so
// no write can slip between the listing and the index being switched on)
func (h *history) idxKeys(id string) []string {
	h.idxMu.Lock()
	built := h.idx != nil
	h.idxMu.Unlock()
	if !built {
		idx := map[string]map[string]bool{}
		for _, e := range h.list() {
			if idx[e.id] == nil {
				idx[e.id] = map[string]bool{}
			}
			idx[e.id][e.key] = true
		}
		h.idxMu.Lock()
		h.idx = idx
		h.idxMu.Unlock()
	}
	h.idxMu.Lock()
	defer h.idxMu.Unlock()
	out := make([]string, 0, len(h.idx[id]))
	for k := range h.idx[id] {
		out = append(out, k)
	}
	return out
}

func (h *history) invalidateStats() {
	h.statsMu.Lock()
	h.stats = nil
	h.statsMu.Unlock()
}

// Maintain folds old days into hourly buckets and deletes what is past the retention. It never runs
// while the clock is behind the stored data (a clock jump back must not cost history).
func (h *history) Maintain() {
	h.flushMu.Lock()
	defer h.flushMu.Unlock()
	defer h.invalidateStats()
	var stored []storedEntry
	if !h.refSet {
		stored = h.list() //read before the flush: on the first run this is what an earlier run left behind
	}
	h.flushLocked() //the last day chunk must be in the database before it can be folded
	entries := h.list()

	now := h.now()
	nowTs := now.Unix()
	for _, e := range entries {
		if e.kind == "m" {
			var m metaRec
			if json.Unmarshal(e.raw, &m) == nil && m.Last > nowTs+int64(clockSlack/time.Second) && m.Last <= nowTs+int64(futureSlack/time.Second) {
				h.logf("The clock is behind the stored uptime history, not removing anything until it catches up", nil)
				return
			}
		}
	}
	//a clock that jumped forward (wrong date at boot, fixed by NTP later) must not take the history with it:
	//maintenance time may move ahead of the previous run (or, on the first run, of the newest stored check)
	//by the real time that passed plus maxForwardStep only
	var ref time.Time
	if h.refSet {
		ref = h.refWall.Add(time.Since(h.refReal))
	} else {
		var newest int64
		for _, e := range stored {
			var m metaRec
			if e.kind == "m" && json.Unmarshal(e.raw, &m) == nil && m.Last > newest && m.Last <= nowTs+int64(futureSlack/time.Second) {
				newest = m.Last
			}
		}
		if newest == 0 {
			ref = now
		} else {
			ref = time.Unix(newest, 0)
		}
	}
	if limit := ref.Add(maxForwardStep); now.After(limit) {
		h.logf("The clock jumped ahead of the stored uptime history, removing old history in small steps only", nil)
		now = limit
	}
	h.refSet, h.refWall, h.refReal = true, now, time.Now()
	retention := h.getRetention()
	cutoff := now.Add(-time.Duration(retention) * 24 * time.Hour)
	cutoffDay := cutoff.UTC().Format("20060102")
	cutoffMonth := cutoff.UTC().Format("200601")
	foldDay := now.Add(-time.Duration(fullResDays) * 24 * time.Hour).UTC().Format("20060102")
	cutoffHour := cutoff.Unix() - cutoff.Unix()%3600

	months := map[string]map[int64]HourBucket{} //month key -> buckets, only the ones touched
	loadMonth := func(id, key string) map[int64]HourBucket {
		if m, ok := months[key]; ok {
			return m
		}
		m := map[int64]HourBucket{}
		for _, e := range entries {
			if e.key == key {
				if dec, err := decodeMonth(e.raw); err == nil {
					m = dec
				} else {
					h.logf("Stored uptime history "+key+" is damaged, starting it fresh", err)
				}
			}
		}
		months[key] = m
		return m
	}
	touched := map[string]bool{}
	var deletes []string
	for _, e := range entries {
		switch e.kind {
		case "d":
			if e.date < cutoffDay { //past retention (the day of the cutoff itself is kept)
				deletes = append(deletes, e.key)
			} else if e.date < foldDay {
				recs, _, err := decodeDay(e.raw, now)
				if err != nil {
					h.logf("Stored uptime history "+e.key+" is damaged, removing it", err)
					deletes = append(deletes, e.key)
					continue
				}
				for hr, b := range hourBuckets(recs) {
					mk := monthKey(e.id, hr)
					m := loadMonth(e.id, mk)
					m[hr] = b //a day holds whole hours, so replace: running this twice gives the same result
					touched[mk] = true
				}
				deletes = append(deletes, e.key) //only after the month chunks are written, see below
			}
		case "h":
			if e.date < cutoffMonth {
				deletes = append(deletes, e.key)
			} else if e.date == cutoffMonth {
				m := loadMonth(e.id, e.key)
				for hr := range m {
					if hr < cutoffHour {
						delete(m, hr)
						touched[e.key] = true
					}
				}
			}
		}
	}
	var failed bool
	for mk := range touched {
		m := months[mk]
		if len(m) == 0 {
			deletes = append(deletes, mk)
			continue
		}
		raw, err := encodeMonth(m)
		if err == nil {
			err = h.store.Write(HistoryTable, mk, json.RawMessage(raw))
			if err == nil {
				h.idxAdd(mk)
			}
		}
		if err != nil {
			h.logf("Cannot write the downsampled uptime history "+mk, err)
			failed = true
		}
	}
	if failed {
		return //keep the full resolution chunks, the next run tries again
	}
	for _, k := range deletes {
		if touched[k] && len(months[k]) > 0 {
			continue
		}
		if err := h.store.Delete(HistoryTable, k); err != nil {
			h.logf("Cannot delete old uptime history "+k, err)
		} else {
			h.idxDel(k)
		}
		h.mu.Lock()
		delete(h.chunks, k)
		h.mu.Unlock()
	}
}

// Hourly returns the hourly series of a target for the last days days (oldest first): downsampled
// buckets for the older part, buckets computed from the stored checks for the recent part. Only the
// keys of this target are read.
func (h *history) Hourly(id string, days int) []HourBucket {
	h.flushMu.Lock()
	h.flushLocked()
	keys := h.idxKeys(id)
	h.flushMu.Unlock() //the reads below do not need to hold up the flush and the maintenance
	if days <= 0 || days > h.getRetention() {
		days = h.getRetention()
	}
	now := h.now()
	since := now.Add(-time.Duration(days) * 24 * time.Hour).Unix()
	byHour := map[int64]HourBucket{}
	for _, k := range keys {
		kind, _, _, ok := parseKey(k)
		if !ok {
			continue
		}
		raw, found := h.readRaw(k)
		if !found {
			continue //deleted by a maintenance run in the meantime
		}
		switch kind {
		case "h":
			if m, err := decodeMonth(raw); err == nil {
				for hr, b := range m {
					if hr >= since-since%3600 {
						byHour[hr] = b
					}
				}
			}
		case "d":
			if recs, _, err := decodeDay(raw, now); err == nil {
				for hr, b := range hourBuckets(recs) {
					if hr >= since-since%3600 {
						byHour[hr] = b
					}
				}
			}
		}
	}
	out := make([]HourBucket, 0, len(byHour))
	for _, b := range byHour {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hour < out[j].Hour })
	return out
}

// scanStats decodes everything stored; the result is cached for statsTTL (and dropped by Maintain and
// RemoveOrphans), and the scan does not hold flushMu, so it never blocks the flush or the maintenance
func (h *history) scanStats() *statsScan {
	h.statsMu.Lock()
	defer h.statsMu.Unlock()
	if h.stats != nil && time.Since(h.statsAt) < h.statsTTL {
		return h.stats
	}
	sc := &statsScan{ids: map[string]bool{}}
	now := h.now()
	for _, e := range h.list() {
		sc.entries++
		sc.bytes += int64(len(e.key) + len(e.raw))
		sc.ids[e.id] = true
		switch e.kind {
		case "d":
			if recs, _, err := decodeDay(e.raw, now); err == nil && len(recs) > 0 && (sc.oldest == 0 || recs[0][0] < sc.oldest) {
				sc.oldest = recs[0][0]
			}
		case "h":
			if m, err := decodeMonth(e.raw); err == nil {
				for hr := range m {
					if sc.oldest == 0 || hr < sc.oldest {
						sc.oldest = hr
					}
				}
			}
		}
	}
	h.stats, h.statsAt = sc, time.Now()
	return sc
}

// Stats counts what is stored. keep = the target IDs that are monitored now (for the orphan count).
func (h *history) Stats(keep map[string]bool) HistoryStats {
	h.Flush()
	sc := h.scanStats()
	st := HistoryStats{Retention: h.getRetention(), Entries: sc.entries, Bytes: sc.bytes, Oldest: sc.oldest, Targets: len(sc.ids)}
	for id := range sc.ids {
		if !keep[id] {
			st.Orphans++
		}
	}
	return st
}

// RemoveOrphans deletes the history of every target not in keep and returns how many targets that was
func (h *history) RemoveOrphans(keep map[string]bool) (int, error) {
	h.flushMu.Lock()
	defer h.flushMu.Unlock()
	h.flushLocked()
	defer h.invalidateStats()
	removed := map[string]bool{}
	var firstErr error
	for _, e := range h.list() {
		if keep[e.id] {
			continue
		}
		if err := h.store.Delete(HistoryTable, e.key); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		removed[e.id] = true
		h.idxDel(e.key)
		h.mu.Lock()
		delete(h.chunks, e.key)
		delete(h.meta, e.id)
		delete(h.metaDirty, e.id)
		h.mu.Unlock()
	}
	return len(removed), firstErr
}
