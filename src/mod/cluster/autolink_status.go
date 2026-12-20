package cluster

import (
	"path/filepath"
	"strings"
	"sync"
	"time"
)

/*
	What is shared with the main server, and what is not.

	At every sync the follower stores a manifest of what it was given: per
	group (proxy rules, redirects, ...) how many files and a hash. The live
	view compares that with the files on this server now, so a follower can say
	"synced", "changed here, the next sync puts it back" or "the main server
	does not share this", in plain words, without asking the main server.
*/

// Sync item states.
const (
	ItemSynced  = "synced"
	ItemDiffer  = "different"
	ItemNotSent = "notsent"
	ItemWaiting = "waiting"
)

type manifestEntry struct {
	ID    string            `json:"id"`
	Count int               `json:"count"`
	Files map[string]string `json:"files"` //path -> sha-256 of the content
}

// SyncItem is one row of the follower's table.
type SyncItem struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	State  string `json:"state"`
	Count  int    `json:"count"`  //items the main server shares in this group
	Differ int    `json:"differ"` //of them, how many differ on this server
	Reason string `json:"reason,omitempty"`
}

type syncGroup struct{ id, label string }

var syncGroups = []syncGroup{
	{"proxy", "Proxy rules"},
	{"redirect", "Redirects"},
	{"access", "Access rules"},
	{"streamproxy", "Stream proxies"},
	{"rules", "Path rules and security rules"},
	{"trusted", "Trusted proxies"},
	{"acme", "Certificate renewal settings"},
	{"certs", "Certificates"},
	{"settings", "Settings and sign-in users"},
	{"ha", "Floating IP settings"},
	{"webuica", "Trust certificate of the admin page"},
}

func groupOf(path string) string {
	top := path
	if i := strings.IndexByte(path, '/'); i >= 0 {
		top = path[:i]
	}
	switch top {
	case "proxy", "redirect", "access", "streamproxy", "certs":
		return top
	case "rules", "ruleset", "waf_central.json":
		return "rules"
	case "trusted_proxies.json":
		return "trusted"
	case "acme_conf.json":
		return "acme"
	case SettingsRoot, ssoRoot:
		return "settings"
	case haRoot:
		return "ha"
	case webUICARoot:
		return "webuica"
	}
	return ""
}

func groupFiles(files []FileEntry) map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, f := range files {
		g := groupOf(f.Path)
		if g == "" {
			continue
		}
		if out[g] == nil {
			out[g] = map[string]string{}
		}
		out[g][f.Path] = HashFiles([]FileEntry{{Path: "", Data: f.Data}})
	}
	return out
}

// buildManifest is what the follower was given, per group.
func buildManifest(p *Payload) []manifestEntry {
	by := groupFiles(p.Files)
	out := []manifestEntry{}
	for _, g := range syncGroups {
		if files := by[g.id]; len(files) > 0 {
			out = append(out, manifestEntry{ID: g.id, Count: len(files), Files: files})
		}
	}
	return out
}

type itemsCache struct {
	mu    sync.Mutex
	at    time.Time
	items []SyncItem
}

var itemsMemo sync.Map //*Manager -> *itemsCache

// SyncItems compares the manifest of the last sync with this server's files.
// It is empty for a node that is not a follower.
func (m *Manager) SyncItems() []SyncItem {
	if m.Role() != RoleFollower {
		return nil
	}
	c, _ := itemsMemo.LoadOrStore(m, &itemsCache{})
	ic := c.(*itemsCache)
	ic.mu.Lock()
	defer ic.mu.Unlock()
	if ic.items != nil && m.opt.Now().Sub(ic.at) < 3*time.Second {
		return ic.items
	}
	ic.items, ic.at = m.syncItemsNow(), m.opt.Now()
	return ic.items
}

func (m *Manager) syncItemsNow() []SyncItem {
	m.mu.RLock()
	st := m.status
	m.mu.RUnlock()
	have := map[string]manifestEntry{}
	for _, e := range st.Manifest {
		have[e.ID] = e
	}
	local := map[string]map[string]string{}
	if p, err := collectRoots(m.opt.ConfDir, m.linkRoots()); err == nil {
		local = groupFiles(p.Files)
	}
	synced := st.AppliedVersion > 0 && st.Manifest != nil //a follower from an older version has no manifest until its next sync
	items := []SyncItem{}
	for _, g := range syncGroups {
		it := SyncItem{ID: g.id, Label: g.label}
		if g.id == "webuica" && synced && len(have[g.id].Files) == 0 {
			continue //the main server does not share its CA (it has none, or "keep its own" is on): this server keeps its own, no row
		}
		switch {
		case g.id == "certs" && synced && !st.CertsSynced:
			it.State, it.Reason = ItemNotSent, "The main server keeps its certificates to itself, so this server uses its own."
		case g.id == "settings" && synced && !st.SettingsSynced:
			it.State, it.Reason = ItemNotSent, "The main server does not share its settings and sign-in users, so this server keeps its own."
		case !synced:
			it.State, it.Reason = ItemWaiting, "Waiting for the first copy from the main server."
		default:
			want, mine := have[g.id].Files, local[g.id]
			it.Count = len(want)
			for p, h := range want {
				if mine[p] != h {
					it.Differ++
				}
			}
			for p := range mine {
				if _, ok := want[p]; !ok {
					it.Differ++
				}
			}
			if g.id == "acme" && st.CertsSynced {
				it.Differ = 0 //this server keeps automatic renewal off by design when certificates are shared
			}
			if it.Differ == 0 {
				it.State = ItemSynced
			} else {
				it.State, it.Reason = ItemDiffer, "Changed on this server. The next sync puts the main server's version back."
			}
		}
		if it.Count == 0 && it.State == ItemSynced {
			continue //the main server has none of these and this server has none either: no row
		}
		items = append(items, it)
	}
	return items
}

// primaryItems is the main server's table of what it copies to the backups: the same groups as a follower's
// table (SyncItems), with the number of items in each. A follower takes a whole snapshot at once, so a group is
// in sync exactly when every follower has the current snapshot; before that it waits for the next copy.
func (m *Manager) primaryItems(followers, upToDate int) []SyncItem {
	p, err := collectRoots(m.opt.ConfDir, m.linkRoots())
	if err != nil || p == nil {
		return nil
	}
	by := groupFiles(p.Files)
	items := []SyncItem{}
	for _, g := range syncGroups {
		files := by[g.id]
		if len(files) == 0 || g.id == "webuica" || (g.id == "settings" && !m.Config().SyncSettings) {
			continue
		}
		it := SyncItem{ID: g.id, Label: g.label, Count: len(files)}
		if g.id == "certs" { // a certificate is a pair of files
			stems := map[string]bool{}
			for path := range files {
				stems[strings.TrimSuffix(path, filepath.Ext(path))] = true
			}
			it.Count = len(stems)
		}
		switch {
		case followers == 0:
			it.State, it.Reason = ItemWaiting, "No backup has checked in yet."
		case upToDate == followers:
			it.State = ItemSynced
		default:
			it.State, it.Reason = ItemWaiting, "Waiting for the backup to copy."
		}
		items = append(items, it)
	}
	return items
}
