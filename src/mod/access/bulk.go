package access

import (
	"errors"
	"maps"
	"sync"
)

/*
	bulk.go

	Additive helpers for bulk editing the IP lists of an access rule (used by
	the blocklist importer in mod/access/blocklistimport). The single entry
	AddIPToBlackList / AddIPToWhiteList copy the whole map and rewrite the
	config file on every call, which is quadratic for hundreds of thousands of
	entries. BulkEditIPList does one copy, one swap and one save.
*/

// IPListKind selects the IP blacklist or the IP whitelist of an access rule
type IPListKind int

const (
	IPListBlack IPListKind = iota
	IPListWhite
)

// bulkMu serialises every edit of the lists and switches: two edits that both copy, change and swap a list
// would otherwise lose one of them
var bulkMu sync.Mutex

// listPtr is the current list; a published map is never changed, only replaced
func (s *AccessRule) listPtr(field **map[string]string) *map[string]string {
	s.listMu.RLock()
	defer s.listMu.RUnlock()
	return *field
}

func (s *AccessRule) list(field **map[string]string) map[string]string {
	if m := s.listPtr(field); m != nil {
		return *m
	}
	return nil
}

func (s *AccessRule) publish(field **map[string]string, m *map[string]string) {
	s.listMu.Lock()
	*field = m
	s.listMu.Unlock()
}

func (s *AccessRule) editList(field **map[string]string, edit func(map[string]string)) {
	bulkMu.Lock()
	defer bulkMu.Unlock()
	next := maps.Clone(s.list(field))
	if next == nil {
		next = map[string]string{}
	}
	edit(next)
	s.publish(field, &next)
	s.SaveChanges()
}

func (s *AccessRule) on(flag *bool) bool {
	s.listMu.RLock()
	defer s.listMu.RUnlock()
	return *flag
}

func (s *AccessRule) toggle(flag *bool, value bool) {
	bulkMu.Lock()
	defer bulkMu.Unlock()
	s.listMu.Lock()
	*flag = value
	s.listMu.Unlock()
	s.SaveChanges()
}

func (s *AccessRule) ipListMap(kind IPListKind) (map[string]string, error) {
	switch kind {
	case IPListBlack:
		if s.listPtr(&s.BlackListIP) == nil {
			return map[string]string{}, nil
		}
		return s.list(&s.BlackListIP), nil
	case IPListWhite:
		if s.listPtr(&s.WhiteListIP) == nil {
			return map[string]string{}, nil
		}
		return s.list(&s.WhiteListIP), nil
	}
	return nil, errors.New("unknown ip list kind")
}

// IPListSize returns the number of entries in the IP list
func (s *AccessRule) IPListSize(kind IPListKind) int {
	m, _ := s.ipListMap(kind)
	return len(m)
}

// IPListHas reports whether the exact key is an entry of the IP list
func (s *AccessRule) IPListHas(kind IPListKind, key string) bool {
	m, _ := s.ipListMap(kind)
	_, ok := m[key]
	return ok
}

// IPListSnapshot returns a copy of the IP list (entry -> comment)
func (s *AccessRule) IPListSnapshot(kind IPListKind) map[string]string {
	m, _ := s.ipListMap(kind)
	return maps.Clone(m)
}

// BulkEditIPList runs edit on a private copy of the list and publishes the
// result atomically with a single config file write. If edit returns an
// error nothing is changed or saved. If saving fails the
// previous list is restored and the error returned.
func (s *AccessRule) BulkEditIPList(kind IPListKind, edit func(m map[string]string) error) error {
	bulkMu.Lock()
	defer bulkMu.Unlock()
	cur, err := s.ipListMap(kind)
	if err != nil {
		return err
	}
	next := maps.Clone(cur)
	if next == nil {
		next = map[string]string{}
	}
	if err := edit(next); err != nil {
		return err
	}

	field := &s.BlackListIP
	if kind == IPListWhite {
		field = &s.WhiteListIP
	}
	old := s.listPtr(field)
	s.publish(field, &next)
	if err := s.SaveChanges(); err != nil {
		s.publish(field, old)
		return err
	}
	return nil
}
