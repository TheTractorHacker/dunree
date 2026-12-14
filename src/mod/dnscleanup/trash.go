package dnscleanup

import (
	"bytes"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Tables of the system database
const (
	trashTable    = "dnscleanup_trash"
	settingsTable = "dnscleanup"
	settingsKey   = "settings"

	// DefaultRetentionDays is how long trashed records are kept; 0 means keep them until they are removed by hand
	DefaultRetentionDays = 30
	// MaxRetentionDays is the longest the setting accepts
	MaxRetentionDays = 3650
	// MaxTrash bounds the archive (database and memory)
	MaxTrash = 10000
	// pendingMaxAge: an archive copy whose delete was never confirmed is dropped after this long
	pendingMaxAge = 24 * time.Hour
)

// Entry states
const (
	StatePending  = "pending"  // archived, the delete at the provider is not confirmed (crash or error in between)
	StateDeleted  = "deleted"  // archived and deleted at the provider; can be restored
	StateRestored = "restored" // created again at the provider
)

// Entry is one archived record
type Entry struct {
	ID          string `json:"id"`
	State       string `json:"state"`
	Provider    string `json:"provider"`
	Source      string `json:"source"` // name of the credential set that was used
	ZoneID      string `json:"zoneId"`
	ZoneName    string `json:"zoneName"`
	Record      Record `json:"record"`
	DeletedAt   string `json:"deletedAt"`
	DeletedBy   string `json:"deletedBy"`
	RestoredAt  string `json:"restoredAt,omitempty"`
	RestoredBy  string `json:"restoredBy,omitempty"`
	NewRecordID string `json:"newRecordId,omitempty"`
	ExpiresAt   string `json:"expiresAt,omitempty"` // computed for the page, never stored
}

// DB is the part of the system database the archive needs
type DB interface {
	NewTable(name string) error
	TableExists(name string) bool
	Write(table, key string, value interface{}) error
	Read(table, key string, assignee interface{}) error
	Delete(table, key string) error
	ListTable(table string) ([][][]byte, error)
}

func newID() string {
	b := make([]byte, 10)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func validEntryID(id string) bool {
	if len(id) != 20 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (s *Service) ensureTables() error {
	for _, t := range []string{trashTable, settingsTable} {
		if !s.db.TableExists(t) {
			if err := s.db.NewTable(t); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Service) loadTrash() []Entry {
	if !s.db.TableExists(trashTable) {
		return nil
	}
	rows, err := s.db.ListTable(trashTable)
	if err != nil {
		return nil
	}
	out := make([]Entry, 0, len(rows))
	for _, kv := range rows {
		if len(kv) < 2 {
			continue
		}
		var e Entry
		if json.Unmarshal(kv[1], &e) != nil || !validEntryID(e.ID) {
			continue
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].DeletedAt != out[j].DeletedAt {
			return out[i].DeletedAt > out[j].DeletedAt
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *Service) saveEntry(e Entry) error {
	e.ExpiresAt = ""
	return s.db.Write(trashTable, e.ID, e)
}

// Trash lists the archive, newest first, with the day each entry will be removed (empty when it is kept for ever)
func (s *Service) Trash() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	es := s.loadTrash()
	days := s.settingsLocked().RetentionDays
	for i := range es {
		if days > 0 {
			if t, err := time.Parse(time.RFC3339, es[i].DeletedAt); err == nil {
				es[i].ExpiresAt = t.Add(time.Duration(days) * 24 * time.Hour).UTC().Format(time.RFC3339)
			}
		}
	}
	return es
}

// PurgeExpired removes entries older than the retention (and unconfirmed ones older than a day) and returns how many
func (s *Service) PurgeExpired() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.purgeExpiredLocked(s.now(), s.settingsLocked().RetentionDays)
}

func (s *Service) purgeExpiredLocked(now time.Time, days int) int {
	n := 0
	for _, e := range s.loadTrash() {
		t, err := time.Parse(time.RFC3339, e.DeletedAt)
		if err != nil {
			continue
		}
		old := days > 0 && now.Sub(t) > time.Duration(days)*24*time.Hour
		stale := e.State == StatePending && now.Sub(t) > pendingMaxAge
		if (old || stale) && s.db.Delete(trashTable, e.ID) == nil {
			n++
			s.audit(Who{Actor: "system"}, "dnscleanup.trash.expire", e.ZoneName+" "+e.Record.Type+" "+e.Record.Name, "ok", map[string]string{"entry": e.ID, "state": e.State})
		}
	}
	return n
}

// wouldPurge counts the entries that a retention of days would remove right now
func (s *Service) wouldPurge(days int) int {
	if days <= 0 {
		return 0
	}
	n := 0
	now := s.now()
	for _, e := range s.loadTrash() {
		if t, err := time.Parse(time.RFC3339, e.DeletedAt); err == nil && now.Sub(t) > time.Duration(days)*24*time.Hour {
			n++
		}
	}
	return n
}

// RemoveFromTrash deletes archive entries for good (ids), or all of them when all is true. Returns how many went.
func (s *Service) RemoveFromTrash(who Who, ids []string, all bool) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	want := map[string]bool{}
	for _, id := range ids {
		if !validEntryID(id) {
			return 0, errors.New("not a valid archive id")
		}
		want[id] = true
	}
	if !all && len(want) == 0 {
		return 0, errors.New("nothing selected")
	}
	n := 0
	for _, e := range s.loadTrash() {
		if !all && !want[e.ID] {
			continue
		}
		if err := s.db.Delete(trashTable, e.ID); err != nil {
			return n, err
		}
		n++
		s.audit(who, "dnscleanup.trash.remove", e.ZoneName+" "+e.Record.Type+" "+e.Record.Name, "ok", map[string]string{"entry": e.ID, "state": e.State})
	}
	return n, nil
}

func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// Export returns the archive as JSON (complete records) or CSV (one line per record; cells that a spreadsheet could
// read as a formula get a leading apostrophe)
func (s *Service) Export(format string) ([]byte, string, error) {
	es := s.Trash()
	switch strings.ToLower(format) {
	case "", "json":
		b, err := json.MarshalIndent(map[string]any{"format": "dunree-dns-trash-1", "entries": es}, "", "  ")
		return b, "application/json", err
	case "csv":
		var buf bytes.Buffer
		w := csv.NewWriter(&buf)
		_ = w.Write([]string{"deleted_at", "state", "provider", "zone", "type", "name", "content", "ttl", "proxied", "priority", "comment", "deleted_by", "restored_at", "expires_at"})
		for _, e := range es {
			px, pr := "", ""
			if e.Record.Proxied != nil {
				px = strconv.FormatBool(*e.Record.Proxied)
			}
			if e.Record.Priority != nil {
				pr = strconv.Itoa(*e.Record.Priority)
			}
			content := e.Record.Content
			if content == "" && len(e.Record.Data) > 0 {
				content = string(e.Record.Data)
			}
			_ = w.Write([]string{e.DeletedAt, e.State, e.Provider, csvSafe(e.ZoneName), e.Record.Type, csvSafe(e.Record.Name), csvSafe(content),
				strconv.Itoa(e.Record.TTL), px, pr, csvSafe(e.Record.Comment), csvSafe(e.DeletedBy), e.RestoredAt, e.ExpiresAt})
		}
		w.Flush()
		return buf.Bytes(), "text/csv; charset=utf-8", w.Error()
	}
	return nil, "", errors.New("format must be json or csv")
}
