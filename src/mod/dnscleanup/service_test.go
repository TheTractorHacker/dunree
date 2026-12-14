package dnscleanup

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// memDB is the system database in memory
type memDB struct {
	mu       sync.Mutex
	tables   map[string]map[string][]byte
	failKeys map[string]bool // Write fails for keys with this prefix
}

func newMemDB() *memDB {
	return &memDB{tables: map[string]map[string][]byte{}, failKeys: map[string]bool{}}
}
func (m *memDB) NewTable(n string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tables[n] == nil {
		m.tables[n] = map[string][]byte{}
	}
	return nil
}
func (m *memDB) TableExists(n string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tables[n] != nil
}
func (m *memDB) Write(t, k string, v interface{}) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failKeys["*"] && t == trashTable {
		return errors.New("disk full")
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	m.tables[t][k] = b
	return nil
}
func (m *memDB) Read(t, k string, out interface{}) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.tables[t][k]
	if !ok {
		return errors.New("not found")
	}
	return json.Unmarshal(b, out)
}
func (m *memDB) Delete(t, k string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.tables[t], k)
	return nil
}
func (m *memDB) ListTable(t string) ([][][]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out [][][]byte
	for k, v := range m.tables[t] {
		out = append(out, [][]byte{[]byte(k), v})
	}
	return out, nil
}

type fakeProfiles struct{ list map[string][3]string } // id -> name, provider, creds

func (f fakeProfiles) DNSProfiles() []ProfileInfo {
	var out []ProfileInfo
	for id, v := range f.list {
		out = append(out, ProfileInfo{ID: id, Name: v[0], Provider: v[1]})
	}
	return out
}
func (f fakeProfiles) DNSProfileCreds(id string) (string, string, error) {
	v, ok := f.list[id]
	if !ok {
		return "", "", errors.New("none")
	}
	return v[1], v[2], nil
}

type auditRec struct {
	Who                    Who
	Event, Target, Outcome string
	Detail                 map[string]string
}

type env struct {
	svc   *Service
	cf    *fakeCF
	db    *memDB
	audit []auditRec
	now   time.Time
	dir   string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	cf := newFakeCF(t)
	db := newMemDB()
	e := &env{cf: cf, db: db, now: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC), dir: t.TempDir()}
	s, err := New(Config{
		DB: db, Vault: NewVault(e.dir),
		Profiles: fakeProfiles{list: map[string][3]string{
			"p1": {"Main Cloudflare", "cloudflare", `{"AuthToken":"tok","BaseURL":"` + cf.base() + `"}`},
			"p2": {"Route53 thing", "route53", `{}`},
		}},
		Hosts:    func() []string { return []string{"www.example.com", "example.com"} },
		LocalIPs: func() []string { return []string{"10.1.0.9"} },
		Audit: func(w Who, ev, tg, out string, d map[string]string) {
			e.audit = append(e.audit, auditRec{w, ev, tg, out, d})
		},
		Now:      func() time.Time { return e.now },
		Provider: Options{Sleep: func(context.Context, time.Duration) {}}, OwnBaseURL: cf.base(),
	})
	if err != nil {
		t.Fatal(err)
	}
	e.svc = s
	if err := s.SetSource(Who{Actor: "admin"}, "acme:p1"); err != nil {
		t.Fatal(err)
	}
	return e
}

var admin = Who{Actor: "admin", IP: "10.0.0.2"}

func (e *env) seed() {
	e.cf.add(zid1, rec(1, "A", "old.example.com", "198.51.100.1"))
	e.cf.add(zid1, rec(2, "A", "www.example.com", "203.0.113.1"))
	px := true
	r3 := rec(3, "MX", "example.com", "mail.example.com")
	r3["priority"] = 10
	r3["comment"] = "mail"
	r3["tags"] = []string{"env:prod"}
	r3["proxied"] = px
	r3["ttl"] = 300
	e.cf.add(zid1, r3)
	e.cf.add(zid1, map[string]any{"id": rid(4), "type": "SRV", "name": "_sip._tcp.example.com", "content": "0 5 5060 sip.example.com", "ttl": 1, "data": map[string]any{"priority": 0, "weight": 5, "port": 5060, "target": "sip.example.com"}})
}

func ids(n ...int) []string {
	var out []string
	for _, i := range n {
		out = append(out, rid(i))
	}
	return out
}

func TestSourcesListsSupportAndOwnToken(t *testing.T) {
	e := newEnv(t)
	var own, p1, p2 *Source
	for _, s := range e.svc.Sources() {
		s := s
		switch s.ID {
		case "own":
			own = &s
		case "acme:p1":
			p1 = &s
		case "acme:p2":
			p2 = &s
		}
	}
	if own == nil || own.Ready || p1 == nil || !p1.Supported || p2 == nil || p2.Supported {
		t.Fatalf("sources %+v %+v %+v", own, p1, p2)
	}
	if err := e.svc.SetSource(admin, "acme:p2"); err == nil {
		t.Fatal("an unsupported provider must not be selectable")
	}
	if err := e.svc.SetSource(admin, "acme:nope"); err == nil {
		t.Fatal("an unknown source must be refused")
	}
}

func TestOwnTokenVerifiedBeforeStoredAndNeverReturned(t *testing.T) {
	e := newEnv(t)
	e.cf.token = "good-token"
	ctx := context.Background()
	if _, err := e.svc.SetOwnToken(ctx, admin, "bad token with spaces"); err == nil {
		t.Fatal("spaces in a token must be refused")
	}
	if _, err := e.svc.SetOwnToken(ctx, admin, "wrong-token"); err == nil || strings.Contains(err.Error(), "wrong-token") {
		t.Fatalf("a token the provider refuses must not be stored: %v", err)
	}
	if e.svc.State().OwnToken {
		t.Fatal("nothing may be stored after a refusal")
	}
	n, err := e.svc.SetOwnToken(ctx, admin, "good-token")
	if err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
	st := e.svc.State()
	b, _ := json.Marshal(st)
	if !st.OwnToken || st.Source != "own" || strings.Contains(string(b), "good-token") {
		t.Fatalf("state %s", b)
	}
	if zs, err := e.svc.Zones(ctx); err != nil || len(zs) != 2 || zs[0].Name != "example.com" {
		t.Fatalf("zones %v %v", zs, err)
	}
	for _, a := range e.audit {
		for _, v := range a.Detail {
			if strings.Contains(v, "good-token") {
				t.Fatalf("token in the audit log: %+v", a)
			}
		}
	}
	if err := e.svc.ClearOwnToken(admin); err != nil || e.svc.State().OwnToken || e.svc.State().Source != "" {
		t.Fatal("clear")
	}
}

func TestPlanChangesNothing(t *testing.T) {
	e := newEnv(t)
	e.seed()
	before, audits := e.cf.count("DELETE"), len(e.audit)
	pl, err := e.svc.Plan(context.Background(), zid1, "trash", ids(1, 2, 99))
	if err != nil {
		t.Fatal(err)
	}
	if len(pl.Items) != 3 || pl.Gone != 1 || !pl.NeedAck || pl.Phrase != "trash 2 records" || pl.Retention != 30 || pl.ZoneName != "example.com" {
		t.Fatalf("plan %+v", pl)
	}
	if e.cf.count("DELETE") != before || len(e.svc.Trash()) != 0 || len(e.audit) != audits {
		t.Fatal("a plan must not change anything")
	}
}

func TestApplyNeedsPhraseAndAck(t *testing.T) {
	e := newEnv(t)
	e.seed()
	req := ApplyRequest{ZoneID: zid1, Mode: "trash", IDs: ids(1, 2), ConfirmText: "trash 2 records"}
	if _, err := e.svc.Apply(context.Background(), admin, req); err == nil || !strings.Contains(err.Error(), "understand") {
		t.Fatalf("a site in use needs the tick: %v", err)
	}
	req.AckInUse = true
	req.ConfirmText = "trash 1 record"
	if _, err := e.svc.Apply(context.Background(), admin, req); err == nil || !strings.Contains(err.Error(), "type the words") {
		t.Fatalf("wrong phrase: %v", err)
	}
	req.ConfirmText = "  TRASH   2 Records "
	if r, err := e.svc.Apply(context.Background(), admin, req); err != nil || r.OK != 2 {
		t.Fatalf("%v %v", r, err)
	}
	if e.cf.has(zid1, rid(1)) || e.cf.has(zid1, rid(2)) {
		t.Fatal("records still at the provider")
	}
}

func TestTrashThenRestoreKeepsEveryField(t *testing.T) {
	e := newEnv(t)
	e.seed()
	res, err := e.svc.Apply(context.Background(), admin, ApplyRequest{ZoneID: zid1, Mode: "trash", IDs: ids(3, 4), ConfirmText: "trash 2 records"})
	if err != nil || res.OK != 2 || res.Failed != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	tr := e.svc.Trash()
	if len(tr) != 2 {
		t.Fatalf("trash %d", len(tr))
	}
	for _, en := range tr {
		if en.State != StateDeleted || en.DeletedBy != "admin" || en.ZoneName != "example.com" || en.Source != "Main Cloudflare" || en.ExpiresAt == "" {
			t.Fatalf("entry %+v", en)
		}
	}
	var ent []string
	for _, en := range tr {
		ent = append(ent, en.ID)
	}
	rr, err := e.svc.Restore(context.Background(), Who{Actor: "second", IP: "10.0.0.3"}, ent)
	if err != nil || rr.OK != 2 {
		t.Fatalf("%+v %v", rr, err)
	}
	// the provider got the same fields back
	var mx, srv map[string]any
	for _, x := range e.cf.records[zid1] {
		switch x["type"] {
		case "MX":
			mx = x
		case "SRV":
			srv = x
		}
	}
	if mx == nil || mx["priority"].(float64) != 10 || mx["comment"] != "mail" || mx["proxied"] != true || mx["ttl"].(float64) != 300 || mx["content"] != "mail.example.com" {
		t.Fatalf("restored MX %v", mx)
	}
	if tags, _ := mx["tags"].([]any); len(tags) != 1 || tags[0] != "env:prod" {
		t.Fatalf("restored tags %v", mx["tags"])
	}
	if srv == nil || srv["data"] == nil || srv["data"].(map[string]any)["port"].(float64) != 5060 {
		t.Fatalf("restored SRV %v", srv)
	}
	// a second restore is refused and creates nothing
	n := len(e.cf.records[zid1])
	rr, _ = e.svc.Restore(context.Background(), admin, ent)
	if rr.Failed != 2 || len(e.cf.records[zid1]) != n {
		t.Fatalf("second restore %+v", rr)
	}
	if got := e.svc.Trash()[0]; got.State != StateRestored || got.RestoredBy == "" || got.NewRecordID == "" {
		t.Fatalf("restored entry %+v", got)
	}
}

func TestPermanentDeleteLeavesNoArchive(t *testing.T) {
	e := newEnv(t)
	e.seed()
	if _, err := e.svc.Apply(context.Background(), admin, ApplyRequest{ZoneID: zid1, Mode: "delete", IDs: ids(1), ConfirmText: "trash 1 record"}); err == nil {
		t.Fatal("the trash phrase must not confirm a permanent delete")
	}
	r, err := e.svc.Apply(context.Background(), admin, ApplyRequest{ZoneID: zid1, Mode: "delete", IDs: ids(1), ConfirmText: "delete 1 record forever"})
	if err != nil || r.OK != 1 || r.Results[0].TrashID != "" {
		t.Fatalf("%+v %v", r, err)
	}
	if len(e.svc.Trash()) != 0 || e.cf.has(zid1, rid(1)) {
		t.Fatal("permanent delete must not archive")
	}
	var found bool
	for _, a := range e.audit {
		if a.Event == "dnscleanup.record.delete" && a.Outcome == "ok" && a.Detail["name"] == "old.example.com" && a.Detail["content"] == "198.51.100.1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("audit %+v", e.audit)
	}
}

func TestPartialFailureIsReportedPerRecord(t *testing.T) {
	e := newEnv(t)
	e.seed()
	e.cf.fail["DELETE "+rid(3)] = 500
	r, err := e.svc.Apply(context.Background(), admin, ApplyRequest{ZoneID: zid1, Mode: "trash", IDs: ids(1, 3, 4), ConfirmText: "trash 3 records"})
	if err != nil {
		t.Fatal(err)
	}
	if r.OK != 2 || r.Failed != 1 {
		t.Fatalf("%+v", r)
	}
	for _, it := range r.Results {
		if it.ID == rid(3) && (it.OK || it.Error == "") {
			t.Fatalf("failed item %+v", it)
		}
	}
	// the failed record is still there and has no archive entry
	if !e.cf.has(zid1, rid(3)) {
		t.Fatal("record 3 must still exist")
	}
	for _, en := range e.svc.Trash() {
		if en.Record.ID == rid(3) {
			t.Fatal("a record that was not deleted must not be in the trash")
		}
	}
	var errs int
	for _, a := range e.audit {
		if a.Outcome == "error" {
			errs++
		}
	}
	if errs != 1 {
		t.Fatalf("audit errors %d", errs)
	}
}

func TestArchiveFailureStopsTheDelete(t *testing.T) {
	e := newEnv(t)
	e.seed()
	e.db.failKeys["*"] = true
	r, err := e.svc.Apply(context.Background(), admin, ApplyRequest{ZoneID: zid1, Mode: "trash", IDs: ids(1), ConfirmText: "trash 1 record"})
	if err != nil {
		t.Fatal(err)
	}
	if r.OK != 0 || r.Failed != 1 || !e.cf.has(zid1, rid(1)) || !strings.Contains(r.Results[0].Error, "NOT deleted") {
		t.Fatalf("%+v", r)
	}
}

func TestRecordGoneAtProviderIsReported(t *testing.T) {
	e := newEnv(t)
	e.seed()
	pl, _ := e.svc.Plan(context.Background(), zid1, "trash", ids(1, 77))
	if pl.Gone != 1 {
		t.Fatalf("%+v", pl)
	}
	r, err := e.svc.Apply(context.Background(), admin, ApplyRequest{ZoneID: zid1, Mode: "trash", IDs: ids(1, 77), ConfirmText: "trash 1 record"})
	if err != nil || r.OK != 1 || r.Failed != 1 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestBatchCapAndIDShape(t *testing.T) {
	e := newEnv(t)
	e.seed()
	many := make([]string, MaxBatch+1)
	for i := range many {
		many[i] = rid(100 + i)
	}
	if _, err := e.svc.Plan(context.Background(), zid1, "trash", many); err == nil {
		t.Fatal("a batch over the cap must be refused")
	}
	for _, bad := range []string{"../../zones", rid(1) + "/x", "'; drop", "", " "} {
		if _, err := e.svc.Plan(context.Background(), zid1, "trash", []string{bad}); err == nil {
			t.Errorf("id %q accepted", bad)
		}
	}
	if _, err := e.svc.Plan(context.Background(), "nothex", "trash", ids(1)); err == nil {
		t.Error("bad zone accepted")
	}
	if _, err := e.svc.Plan(context.Background(), zid1, "archive", ids(1)); err == nil {
		t.Error("bad mode accepted")
	}
	if _, err := e.svc.Plan(context.Background(), "cccccccccccccccccccccccccccccccc", "trash", ids(1)); err == nil || !strings.Contains(err.Error(), "not in the account") {
		t.Errorf("a zone of another account: %v", err)
	}
}

func TestRetentionPurgeAndShorterNeedsConfirmation(t *testing.T) {
	e := newEnv(t)
	e.seed()
	ctx := context.Background()
	if _, err := e.svc.Apply(ctx, admin, ApplyRequest{ZoneID: zid1, Mode: "trash", IDs: ids(1), ConfirmText: "trash 1 record"}); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(10 * 24 * time.Hour)
	if _, err := e.svc.Apply(ctx, admin, ApplyRequest{ZoneID: zid1, Mode: "trash", IDs: ids(3), ConfirmText: "trash 1 record"}); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(25 * 24 * time.Hour) // first entry 35 days old, second 25
	if e.svc.Settings().RetentionDays != 30 {
		t.Fatal("default retention is 30 days")
	}
	// shorter than now: 20 days would remove the 25 and 35 day old entries -> needs confirmation
	n, err := e.svc.SetRetention(admin, 20, false)
	if err == nil || n != 2 || len(e.svc.Trash()) != 2 {
		t.Fatalf("shorter must ask first: n=%d err=%v trash=%d", n, err, len(e.svc.Trash()))
	}
	// a longer time never needs confirmation and removes nothing
	if _, err := e.svc.SetRetention(admin, 90, false); err != nil || len(e.svc.Trash()) != 2 {
		t.Fatalf("longer: %v", err)
	}
	// the daily purge keeps what the setting allows
	if e.svc.PurgeExpired() != 0 {
		t.Fatal("nothing is older than 90 days")
	}
	if n, err := e.svc.SetRetention(admin, 30, true); err != nil || n != 1 || len(e.svc.Trash()) != 1 {
		t.Fatalf("confirmed shorter: n=%d err=%v trash=%d", n, err, len(e.svc.Trash()))
	}
	// 0 keeps for ever
	if _, err := e.svc.SetRetention(admin, 0, false); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(5000 * 24 * time.Hour)
	if e.svc.PurgeExpired() != 0 || len(e.svc.Trash()) != 1 {
		t.Fatal("retention 0 must keep for ever")
	}
	if e.svc.Trash()[0].ExpiresAt != "" {
		t.Fatal("no expiry shown when kept for ever")
	}
	for _, bad := range []int{-1, MaxRetentionDays + 1} {
		if _, err := e.svc.SetRetention(admin, bad, true); err == nil {
			t.Errorf("%d accepted", bad)
		}
	}
}

func TestPendingEntriesExpireAndCannotBeRestored(t *testing.T) {
	e := newEnv(t)
	e.seed()
	pending := Entry{ID: newID(), State: StatePending, Provider: "cloudflare", ZoneID: zid1, ZoneName: "example.com", Record: Record{ID: rid(9), Type: "A", Name: "x.example.com", Content: "1.1.1.1"}, DeletedAt: e.now.Format(time.RFC3339), DeletedBy: "admin"}
	if err := e.svc.saveEntry(pending); err != nil {
		t.Fatal(err)
	}
	r, _ := e.svc.Restore(context.Background(), admin, []string{pending.ID})
	if r.Failed != 1 || !strings.Contains(r.Results[0].Error, "never confirmed") {
		t.Fatalf("%+v", r)
	}
	e.now = e.now.Add(25 * time.Hour)
	if e.svc.PurgeExpired() != 1 {
		t.Fatal("an unconfirmed entry older than a day is dropped")
	}
}

func TestRemoveFromTrashAndExport(t *testing.T) {
	e := newEnv(t)
	e.seed()
	e.cf.add(zid1, rec(5, "TXT", "evil.example.com", "=HYPERLINK(\"http://x\")"))
	if _, err := e.svc.Apply(context.Background(), admin, ApplyRequest{ZoneID: zid1, Mode: "trash", IDs: ids(5, 1), ConfirmText: "trash 2 records"}); err != nil {
		t.Fatal(err)
	}
	b, ct, err := e.svc.Export("csv")
	if err != nil || !strings.HasPrefix(ct, "text/csv") {
		t.Fatalf("%v %s", err, ct)
	}
	rows, err := csv.NewReader(strings.NewReader(string(b))).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatalf("rows %v %v", rows, err)
	}
	for _, row := range rows[1:] {
		if strings.HasPrefix(row[6], "=") {
			t.Fatalf("formula not neutralised: %q", row[6])
		}
	}
	jb, _, err := e.svc.Export("json")
	var doc struct {
		Format  string  `json:"format"`
		Entries []Entry `json:"entries"`
	}
	if err != nil || json.Unmarshal(jb, &doc) != nil || doc.Format == "" || len(doc.Entries) != 2 {
		t.Fatalf("json export %v %s", err, jb)
	}
	if _, _, err := e.svc.Export("xml"); err == nil {
		t.Fatal("unknown format")
	}
	if _, err := e.svc.RemoveFromTrash(admin, []string{"../x"}, false); err == nil {
		t.Fatal("bad archive id accepted")
	}
	if n, err := e.svc.RemoveFromTrash(admin, nil, true); err != nil || n != 2 || len(e.svc.Trash()) != 0 {
		t.Fatalf("remove all %d %v", n, err)
	}
}

func TestRateLimitedProviderStopsTheBatch(t *testing.T) {
	e := newEnv(t)
	e.seed()
	e.cf.limit429 = 1000
	_, err := e.svc.Apply(context.Background(), admin, ApplyRequest{ZoneID: zid1, Mode: "trash", IDs: ids(1, 3), ConfirmText: "trash 2 records"})
	if err == nil || !strings.Contains(err.Error(), "rate limiting") {
		t.Fatalf("planning is rate limited: %v", err)
	}
	if len(e.svc.Trash()) != 0 {
		t.Fatal("nothing may be archived")
	}
}

func TestRecordsViewCarriesTheHints(t *testing.T) {
	e := newEnv(t)
	e.seed()
	v, err := e.svc.Records(context.Background(), zid1)
	if err != nil || v.Zone.Name != "example.com" || len(v.Records) != 4 {
		t.Fatalf("%+v %v", v, err)
	}
	if !HasDanger(v.Analysis.Flags[rid(2)]) {
		t.Fatalf("www is used by a site: %v", v.Analysis.Flags)
	}
}

func TestVaultSealsAndDetectsTampering(t *testing.T) {
	dir := t.TempDir()
	v := NewVault(dir)
	if err := v.Set("tok_abcdef"); err != nil {
		t.Fatal(err)
	}
	got, ok, err := v.Get()
	if err != nil || !ok || got != "tok_abcdef" {
		t.Fatalf("%q %v %v", got, ok, err)
	}
	raw, _ := readAll(dir + "/" + sealedFile)
	if strings.Contains(raw, "tok_abcdef") {
		t.Fatal("token stored in the clear")
	}
	if !IsSecretFile("dnscleanup/token.sealed") || !IsSecretFile("./dnscleanup/dnscleanup.key") || IsSecretFile("dnscleanup/other") {
		t.Fatal("IsSecretFile")
	}
	if err := writeFileAtomic(dir+"/"+keyFileName, []byte(strings.Repeat("00", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.Get(); !errors.Is(err, ErrTampered) {
		t.Fatalf("a replaced master key must be detected: %v", err)
	}
	if err := v.Set("has space"); err == nil {
		t.Fatal("spaces refused")
	}
	if err := v.Clear(); err != nil || v.IsSet() {
		t.Fatal("clear")
	}
}

func readAll(p string) (string, error) {
	b, err := os.ReadFile(p)
	return string(b), err
}

func TestRateLimitDuringDeleteStopsTheRest(t *testing.T) {
	e := newEnv(t)
	e.seed()
	e.cf.rateDel = true
	r, err := e.svc.Apply(context.Background(), admin, ApplyRequest{ZoneID: zid1, Mode: "trash", IDs: ids(1, 3, 4), ConfirmText: "trash 3 records"})
	if err != nil {
		t.Fatal(err)
	}
	if r.OK != 0 || r.Failed != 3 {
		t.Fatalf("%+v", r)
	}
	if got := e.cf.count("DELETE"); got != cfMaxRetries+1 {
		t.Fatalf("after the rate limit the other records must not be tried: %d DELETE calls", got)
	}
	if !strings.HasPrefix(r.Results[1].Error, "not attempted") || len(e.svc.Trash()) != 0 {
		t.Fatalf("%+v", r.Results)
	}
}

func TestLookupOnlyChecksCNAMETargets(t *testing.T) {
	e := newEnv(t)
	e.seed()
	e.cf.add(zid1, rec(6, "CNAME", "a.example.com", "dead.invalid"))
	e.cf.add(zid1, rec(7, "CNAME", "b.example.com", "alive.example.net"))
	e.cf.add(zid1, rec(8, "CNAME", "c.example.com", "slow.example.net"))
	e.svc.resolve = func(ctx context.Context, host string) error {
		switch host {
		case "dead.invalid":
			return &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		case "slow.example.net":
			return &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
		}
		return nil
	}
	got, err := e.svc.Lookup(context.Background(), zid1, append(ids(1, 6, 7, 8), rid(99)))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{rid(1): "skipped", rid(6): "missing", rid(7): "ok", rid(8): "unknown", rid(99): "unknown"}
	for _, r := range got {
		if want[r.ID] != r.Status {
			t.Errorf("%s: %s, want %s", r.ID, r.Status, want[r.ID])
		}
	}
	if _, err := e.svc.Lookup(context.Background(), zid1, nil); err == nil {
		t.Fatal("empty")
	}
}
