package dnscleanup

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// MaxBatch is the most records one apply may remove
const MaxBatch = 50

// Who is the person behind a request, for the audit log
type Who struct{ Actor, IP string }

// ProfileInfo is a saved ACME DNS credential set (mod/acme DNS profile) without its secrets
type ProfileInfo struct{ ID, Name, Provider string }

// ProfileSource gives access to the DNS credential sets the ACME client already stores. Credentials are only read
// to sign requests and are never returned to the page.
type ProfileSource interface {
	DNSProfiles() []ProfileInfo
	DNSProfileCreds(id string) (provider, credentialsJSON string, err error)
}

// Config wires the service to the rest of Dunree
type Config struct {
	DB       DB
	Vault    *Vault
	Profiles ProfileSource
	Hosts    func() []string                                                        // host names and aliases of the proxy rules
	LocalIPs func() []string                                                        // addresses of this server
	Audit    func(who Who, event, target, outcome string, detail map[string]string) // nil: no audit
	Now      func() time.Time
	Provider Options
	// OwnBaseURL overrides the API address for the token saved here (empty: the provider's documented address); tests use it
	OwnBaseURL string
	// Resolve looks a name up (nil: the system resolver); tests replace it
	Resolve func(ctx context.Context, host string) error
}

// Service is the DNS cleanup. One operation that changes records runs at a time.
type Service struct {
	db       DB
	vault    *Vault
	profiles ProfileSource
	hosts    func() []string
	localIPs func() []string
	auditFn  func(who Who, event, target, outcome string, detail map[string]string)
	nowFn    func() time.Time
	opt      Options
	ownBase  string
	resolve  func(ctx context.Context, host string) error

	mu sync.Mutex // settings, archive and the changing operations
}

// Settings are stored in the system database
type Settings struct {
	Source        string `json:"source"`        // "own" or "acme:<profile id>"; empty = not chosen yet
	RetentionDays int    `json:"retentionDays"` // 0 = keep until removed by hand
	RetentionSet  bool   `json:"retentionSet"`  // false = the default (30) applies
}

// New creates the service and its tables
func New(c Config) (*Service, error) {
	if c.DB == nil || c.Vault == nil {
		return nil, errors.New("dnscleanup: database and vault are required")
	}
	s := &Service{db: c.DB, vault: c.Vault, profiles: c.Profiles, hosts: c.Hosts, localIPs: c.LocalIPs, auditFn: c.Audit, nowFn: c.Now, opt: c.Provider, ownBase: c.OwnBaseURL, resolve: c.Resolve}
	if err := s.ensureTables(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Service) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) audit(who Who, event, target, outcome string, detail map[string]string) {
	if s.auditFn != nil {
		s.auditFn(who, event, target, outcome, detail)
	}
}

func (s *Service) settingsLocked() Settings {
	var st Settings
	_ = s.db.Read(settingsTable, settingsKey, &st)
	if !st.RetentionSet {
		st.RetentionDays = DefaultRetentionDays
	}
	return st
}

// Settings returns the stored settings (the default retention when never set)
func (s *Service) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settingsLocked()
}

func (s *Service) saveSettingsLocked(st Settings) error {
	return s.db.Write(settingsTable, settingsKey, st)
}

// SetRetention changes how long trashed records are kept (0 = until removed by hand). A shorter time that would remove
// entries right now needs confirmShorter; the number it would remove is returned either way.
func (s *Service) SetRetention(who Who, days int, confirmShorter bool) (affected int, err error) {
	if days < 0 || days > MaxRetentionDays {
		return 0, fmt.Errorf("the time must be between 0 (keep for ever) and %d days", MaxRetentionDays)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.settingsLocked()
	shorter := days > 0 && (cur.RetentionDays == 0 || days < cur.RetentionDays)
	if shorter {
		affected = s.wouldPurge(days)
		if affected > 0 && !confirmShorter {
			return affected, fmt.Errorf("this would remove %d archived records that are older than %d days; confirm to continue", affected, days)
		}
	}
	cur.RetentionDays, cur.RetentionSet = days, true
	if err := s.saveSettingsLocked(cur); err != nil {
		return 0, err
	}
	s.audit(who, "dnscleanup.retention", "trash", "ok", map[string]string{"days": fmt.Sprint(days), "removedNow": fmt.Sprint(affected)})
	if shorter && affected > 0 {
		s.purgeExpiredLocked(s.now(), days)
	}
	return affected, nil
}

// Source is one credential set the page offers
type Source struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Provider  string `json:"provider"`
	Supported bool   `json:"supported"`
	Ready     bool   `json:"ready"` // can be used now (own token stored)
}

// Sources lists the own token entry and every ACME DNS profile
func (s *Service) Sources() []Source {
	out := []Source{{ID: "own", Name: "Cloudflare API token saved here", Provider: "cloudflare", Supported: true, Ready: s.vault.IsSet()}}
	if s.profiles != nil {
		ps := s.profiles.DNSProfiles()
		sort.Slice(ps, func(i, j int) bool { return strings.ToLower(ps[i].Name) < strings.ToLower(ps[j].Name) })
		for _, p := range ps {
			sup := IsSupported(p.Provider)
			out = append(out, Source{ID: "acme:" + p.ID, Name: p.Name, Provider: strings.ToLower(p.Provider), Supported: sup, Ready: sup})
		}
	}
	return out
}

// SetSource chooses the credential set used by the page
func (s *Service) SetSource(who Who, id string) error {
	var found *Source
	for _, so := range s.Sources() {
		so := so
		if so.ID == id {
			found = &so
		}
	}
	if found == nil {
		return errors.New("unknown credential set")
	}
	if !found.Supported {
		return errors.New("this DNS provider is not supported by DNS cleanup yet")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.settingsLocked()
	st.Source = id
	if err := s.saveSettingsLocked(st); err != nil {
		return err
	}
	s.audit(who, "dnscleanup.source", found.Name, "ok", map[string]string{"source": id, "provider": found.Provider})
	return nil
}

// SetOwnToken stores a Cloudflare API token after the provider accepted it (it must be able to list zones).
// Nothing is stored when the check fails.
func (s *Service) SetOwnToken(ctx context.Context, who Who, token string) (zones int, err error) {
	token = strings.TrimSpace(token)
	if err := ValidToken(token); err != nil {
		return 0, err
	}
	p, err := NewCloudflare(CloudflareCreds{Token: token, BaseURL: s.ownBase}, s.opt)
	if err != nil {
		return 0, err
	}
	zs, err := p.ListZones(ctx)
	if err != nil {
		return 0, err
	}
	if err := s.vault.Set(token); err != nil {
		return 0, errors.New("could not store the token safely")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.settingsLocked()
	st.Source = "own"
	if err := s.saveSettingsLocked(st); err != nil {
		return 0, err
	}
	s.audit(who, "dnscleanup.token.set", "own token", "ok", map[string]string{"zones": fmt.Sprint(len(zs))})
	return len(zs), nil
}

// ClearOwnToken removes the stored token
func (s *Service) ClearOwnToken(who Who) error {
	if err := s.vault.Clear(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.settingsLocked(); st.Source == "own" {
		st.Source = ""
		_ = s.saveSettingsLocked(st)
	}
	s.audit(who, "dnscleanup.token.clear", "own token", "ok", nil)
	return nil
}

// providerFor builds the provider of the chosen credential set; label is its display name
func (s *Service) providerFor(src string) (Provider, string, error) {
	switch {
	case src == "":
		return nil, "", errors.New("choose where the DNS access comes from first")
	case src == "own":
		tok, ok, err := s.vault.Get()
		if err != nil {
			return nil, "", err
		}
		if !ok {
			return nil, "", errors.New("no Cloudflare API token is saved here")
		}
		p, err := NewCloudflare(CloudflareCreds{Token: tok, BaseURL: s.ownBase}, s.opt)
		return p, "Cloudflare API token saved here", err
	case strings.HasPrefix(src, "acme:") && s.profiles != nil:
		id := strings.TrimPrefix(src, "acme:")
		name := ""
		for _, pi := range s.profiles.DNSProfiles() {
			if pi.ID == id {
				name = pi.Name
			}
		}
		prov, creds, err := s.profiles.DNSProfileCreds(id)
		if err != nil {
			return nil, "", errors.New("that ACME DNS profile no longer exists")
		}
		p, err := ProviderFromACME(prov, creds, s.opt)
		return p, name, err
	}
	return nil, "", errors.New("unknown credential set")
}

func (s *Service) provider() (Provider, string, error) {
	return s.providerFor(s.Settings().Source)
}

// Zones lists the zones the chosen credentials can see
func (s *Service) Zones(ctx context.Context) ([]Zone, error) {
	p, _, err := s.provider()
	if err != nil {
		return nil, err
	}
	zs, err := p.ListZones(ctx)
	if err != nil {
		return nil, err
	}
	sort.Slice(zs, func(i, j int) bool { return zs[i].Name < zs[j].Name })
	return zs, nil
}

func (s *Service) zoneName(ctx context.Context, p Provider, zoneID string) (string, error) {
	zs, err := p.ListZones(ctx)
	if err != nil {
		return "", err
	}
	for _, z := range zs {
		if z.ID == zoneID {
			return z.Name, nil
		}
	}
	return "", errors.New("this zone is not in the account of the chosen credentials")
}

// RecordsView is what the page shows for one zone
type RecordsView struct {
	Zone     Zone     `json:"zone"`
	Records  []Record `json:"records"`
	Analysis Analysis `json:"analysis"`
}

func (s *Service) hostList() []string {
	if s.hosts == nil {
		return nil
	}
	return s.hosts()
}

func (s *Service) ipList() []string {
	if s.localIPs == nil {
		return nil
	}
	return s.localIPs()
}

func sortRecords(rs []Record) {
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].Name != rs[j].Name {
			return rs[i].Name < rs[j].Name
		}
		if rs[i].Type != rs[j].Type {
			return rs[i].Type < rs[j].Type
		}
		return rs[i].ID < rs[j].ID
	})
}

// Records lists the records of a zone with the offline hints
func (s *Service) Records(ctx context.Context, zoneID string) (*RecordsView, error) {
	p, _, err := s.provider()
	if err != nil {
		return nil, err
	}
	if !p.ValidID(zoneID) {
		return nil, errors.New("not a valid zone id")
	}
	zn, err := s.zoneName(ctx, p, zoneID)
	if err != nil {
		return nil, err
	}
	rs, err := p.ListRecords(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	sortRecords(rs)
	return &RecordsView{Zone: Zone{ID: zoneID, Name: zn}, Records: rs, Analysis: Analyze(zn, rs, s.hostList(), s.ipList())}, nil
}

// PlanItem is one record of a plan
type PlanItem struct {
	Record Record `json:"record"`
	Flags  []Flag `json:"flags"`
	Gone   bool   `json:"gone,omitempty"` // the id is no longer in the zone
}

// Plan is the dry run: exactly what Apply would do
type Plan struct {
	Mode      string     `json:"mode"` // trash or delete
	ZoneID    string     `json:"zoneId"`
	ZoneName  string     `json:"zoneName"`
	Items     []PlanItem `json:"items"`
	Phrase    string     `json:"phrase"`    // what the administrator must type
	NeedAck   bool       `json:"needAck"`   // a record is served by a Dunree site: an extra tick is required
	Retention int        `json:"retention"` // days the archive keeps the copy (trash mode)
	Gone      int        `json:"gone"`
}

// Phrase is the text that confirms a batch
func Phrase(mode string, n int) string {
	word := "records"
	if n == 1 {
		word = "record"
	}
	if mode == "delete" {
		return fmt.Sprintf("delete %d %s forever", n, word)
	}
	return fmt.Sprintf("trash %d %s", n, word)
}

func normPhrase(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), " ")) }

func (s *Service) plan(ctx context.Context, p Provider, zoneID, mode string, ids []string, retention int) (*Plan, error) {
	if mode != "trash" && mode != "delete" {
		return nil, errors.New("mode must be trash or delete")
	}
	if !p.ValidID(zoneID) {
		return nil, errors.New("not a valid zone id")
	}
	seen := map[string]bool{}
	var want []string
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		if !p.ValidID(id) {
			return nil, errors.New("not a valid record id")
		}
		seen[id] = true
		want = append(want, id)
	}
	if len(want) == 0 {
		return nil, errors.New("mark at least one record")
	}
	if len(want) > MaxBatch {
		return nil, fmt.Errorf("at most %d records at a time", MaxBatch)
	}
	zn, err := s.zoneName(ctx, p, zoneID)
	if err != nil {
		return nil, err
	}
	rs, err := p.ListRecords(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	an := Analyze(zn, rs, s.hostList(), s.ipList())
	byID := map[string]Record{}
	for _, r := range rs {
		byID[r.ID] = r
	}
	pl := &Plan{Mode: mode, ZoneID: zoneID, ZoneName: zn, Retention: retention}
	for _, id := range want {
		r, ok := byID[id]
		if !ok {
			pl.Items = append(pl.Items, PlanItem{Record: Record{ID: id}, Gone: true})
			pl.Gone++
			continue
		}
		fl := an.Flags[id]
		pl.Items = append(pl.Items, PlanItem{Record: r, Flags: fl})
		if HasDanger(fl) {
			pl.NeedAck = true
		}
	}
	pl.Phrase = Phrase(mode, len(want)-pl.Gone)
	return pl, nil
}

// Plan shows what an apply would do (reads only)
func (s *Service) Plan(ctx context.Context, zoneID, mode string, ids []string) (*Plan, error) {
	p, _, err := s.provider()
	if err != nil {
		return nil, err
	}
	return s.plan(ctx, p, zoneID, mode, ids, s.Settings().RetentionDays)
}

// ApplyRequest is a confirmed batch
type ApplyRequest struct {
	ZoneID      string
	Mode        string
	IDs         []string
	ConfirmText string
	AckInUse    bool
}

// ItemResult is the outcome of one record
type ItemResult struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	TrashID string `json:"trashId,omitempty"`
}

// ApplyResult lists every record, successes and failures alike
type ApplyResult struct {
	Mode    string       `json:"mode"`
	Results []ItemResult `json:"results"`
	OK      int          `json:"ok"`
	Failed  int          `json:"failed"`
}

func brief(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

// Apply removes the records: archive first (trash mode), then delete at the provider, record by record. The caller
// has checked the administrator's password. The records are read from the provider again; nothing about a record
// comes from the request except its id.
func (s *Service) Apply(ctx context.Context, who Who, req ApplyRequest) (*ApplyResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.settingsLocked()
	p, srcName, err := s.providerFor(cur.Source)
	if err != nil {
		return nil, err
	}
	pl, err := s.plan(ctx, p, req.ZoneID, req.Mode, req.IDs, cur.RetentionDays)
	if err != nil {
		return nil, err
	}
	if pl.Phrase == "" || len(pl.Items) == pl.Gone {
		return nil, errors.New("none of the marked records exists any more; refresh the list")
	}
	if normPhrase(req.ConfirmText) != normPhrase(pl.Phrase) {
		return nil, fmt.Errorf("type the words \"%s\" to confirm", pl.Phrase)
	}
	if pl.NeedAck && !req.AckInUse {
		return nil, errors.New("a marked record is used by one of your Dunree sites; tick the box that says you understand")
	}
	if req.Mode == "trash" && len(s.loadTrash())+len(pl.Items) > MaxTrash {
		return nil, errors.New("the trash is full; export it and empty it first")
	}
	res := &ApplyResult{Mode: req.Mode}
	stop := ""
	event := "dnscleanup.record." + req.Mode
	for _, it := range pl.Items {
		r := it.Record
		ir := ItemResult{ID: r.ID, Type: r.Type, Name: r.Name}
		target := pl.ZoneName + " " + r.Type + " " + r.Name
		detail := map[string]string{"zone": pl.ZoneName, "type": r.Type, "name": r.Name, "content": brief(r.Content), "provider": p.Name(), "mode": req.Mode}
		switch {
		case it.Gone:
			ir.Error = "this record no longer exists at the provider"
			ir.ID = r.ID
		case stop != "":
			ir.Error = stop
		case ctx.Err() != nil:
			stop = "not attempted: the request was cancelled or took too long"
			ir.Error = stop
		default:
			ir = s.applyOne(ctx, who, p, srcName, pl, r, req.Mode, detail, target)
			if strings.Contains(ir.Error, ErrRateLimited.Error()) {
				stop = "not attempted: " + ErrRateLimited.Error()
			}
		}
		if it.Gone || (!ir.OK && !strings.HasPrefix(ir.Error, "not attempted")) {
			detail["error"] = brief(ir.Error)
			s.audit(who, event, target, "error", detail)
		} else if ir.OK {
			if ir.TrashID != "" {
				detail["entry"] = ir.TrashID
			}
			s.audit(who, event, target, "ok", detail)
		}
		if ir.OK {
			res.OK++
		} else {
			res.Failed++
		}
		res.Results = append(res.Results, ir)
	}
	return res, nil
}

func (s *Service) applyOne(ctx context.Context, who Who, p Provider, srcName string, pl *Plan, r Record, mode string, detail map[string]string, target string) ItemResult {
	ir := ItemResult{ID: r.ID, Type: r.Type, Name: r.Name}
	var e Entry
	if mode == "trash" {
		e = Entry{ID: newID(), State: StatePending, Provider: p.Name(), Source: srcName, ZoneID: pl.ZoneID, ZoneName: pl.ZoneName, Record: r,
			DeletedAt: s.now().Format(time.RFC3339), DeletedBy: who.Actor}
		if err := s.saveEntry(e); err != nil {
			ir.Error = "the copy for the trash could not be saved, so the record was NOT deleted"
			return ir
		}
	}
	err := p.DeleteRecord(ctx, pl.ZoneID, r.ID)
	if err != nil {
		if mode == "trash" {
			_ = s.db.Delete(trashTable, e.ID) // nothing was deleted, so nothing to keep
		}
		ir.Error = err.Error()
		return ir
	}
	if mode == "trash" {
		e.State = StateDeleted
		if err := s.saveEntry(e); err != nil {
			// the record is gone and the pending copy is still there: say so, it can still be restored by hand from the export
			ir.OK, ir.TrashID = true, e.ID
			ir.Error = "deleted, but the trash entry could not be marked; it stays listed as unconfirmed"
			return ir
		}
		ir.TrashID = e.ID
	}
	ir.OK = true
	return ir
}

// RestoreResult is the outcome of a restore
type RestoreResult struct {
	Results []ItemResult `json:"results"`
	OK      int          `json:"ok"`
	Failed  int          `json:"failed"`
}

// Restore creates archived records again at the provider (same zone, same fields). The credentials of the chosen
// source are used; the archive entry keeps its data and is marked restored.
func (s *Service) Restore(ctx context.Context, who Who, ids []string) (*RestoreResult, error) {
	if len(ids) == 0 {
		return nil, errors.New("nothing selected")
	}
	if len(ids) > MaxBatch {
		return nil, fmt.Errorf("at most %d records at a time", MaxBatch)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, _, err := s.providerFor(s.settingsLocked().Source)
	if err != nil {
		return nil, err
	}
	all := map[string]Entry{}
	for _, e := range s.loadTrash() {
		all[e.ID] = e
	}
	res := &RestoreResult{}
	seen := map[string]bool{}
	for _, id := range ids {
		if !validEntryID(id) {
			return nil, errors.New("not a valid archive id")
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		e, ok := all[id]
		ir := ItemResult{ID: id, Type: e.Record.Type, Name: e.Record.Name}
		target := e.ZoneName + " " + e.Record.Type + " " + e.Record.Name
		detail := map[string]string{"zone": e.ZoneName, "type": e.Record.Type, "name": e.Record.Name, "content": brief(e.Record.Content), "entry": id}
		switch {
		case !ok:
			ir.Error = "this entry is not in the trash any more"
		case e.Provider != p.Name():
			ir.Error = "this record belongs to another DNS provider than the one chosen now"
		case e.State == StateRestored:
			ir.Error = "this record was already restored"
		case e.State != StateDeleted:
			ir.Error = "the delete of this record was never confirmed; check the zone, the record may still exist"
		default:
			nr, err := p.CreateRecord(ctx, e.ZoneID, e.Record)
			if err != nil {
				ir.Error = err.Error()
			} else {
				e.State, e.RestoredAt, e.RestoredBy, e.NewRecordID = StateRestored, s.now().Format(time.RFC3339), who.Actor, nr.ID
				if serr := s.saveEntry(e); serr != nil {
					ir.Error = "restored, but the trash entry could not be marked"
				}
				ir.OK = true
			}
		}
		if ir.OK {
			res.OK++
			s.audit(who, "dnscleanup.record.restore", target, "ok", detail)
		} else {
			res.Failed++
			detail["error"] = brief(ir.Error)
			s.audit(who, "dnscleanup.record.restore", target, "error", detail)
		}
		res.Results = append(res.Results, ir)
	}
	return res, nil
}

// State is what the page needs on load
type State struct {
	Providers []string `json:"supportedProviders"`
	Sources   []Source `json:"sources"`
	Source    string   `json:"source"`
	Retention int      `json:"retentionDays"`
	OwnToken  bool     `json:"ownTokenSet"`
	Trash     int      `json:"trashCount"`
	MaxBatch  int      `json:"maxBatch"`
	APIBase   string   `json:"apiBase"`
}

// State summarises the configuration (no secrets)
func (s *Service) State() State {
	st := s.Settings()
	s.mu.Lock()
	n := len(s.loadTrash())
	s.mu.Unlock()
	return State{Providers: SupportedProviders(), Sources: s.Sources(), Source: st.Source, Retention: st.RetentionDays,
		OwnToken: s.vault.IsSet(), Trash: n, MaxBatch: MaxBatch, APIBase: CloudflareAPIBase}
}
