package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/auth"
	db "github.com/TheTractorHacker/dunree/mod/database"
	"github.com/TheTractorHacker/dunree/mod/dnscleanup"
	"github.com/TheTractorHacker/dunree/mod/info/logger"
	"github.com/TheTractorHacker/dunree/mod/secaudit"
)

const (
	dcZone = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1"
	dcRec1 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbb0001"
	dcRec2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbb0002"
)

// dcFakeCF is the least of the Cloudflare API the handlers need
type dcFakeCF struct {
	mu   sync.Mutex
	recs []map[string]any
}

func (f *dcFakeCF) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	send := func(res any) {
		json.NewEncoder(w).Encode(map[string]any{"success": true, "result": res, "result_info": map[string]any{"page": 1, "total_pages": 1}})
	}
	p := strings.TrimPrefix(r.URL.Path, "/v4")
	switch {
	case p == "/zones":
		send([]map[string]any{{"id": dcZone, "name": "example.com"}})
	case p == "/zones/"+dcZone+"/dns_records" && r.Method == "GET":
		send(f.recs)
	case p == "/zones/"+dcZone+"/dns_records" && r.Method == "POST":
		var b map[string]any
		json.NewDecoder(r.Body).Decode(&b)
		b["id"] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbb0099"
		f.recs = append(f.recs, b)
		send(b)
	case strings.HasPrefix(p, "/zones/"+dcZone+"/dns_records/") && r.Method == "DELETE":
		id := strings.TrimPrefix(p, "/zones/"+dcZone+"/dns_records/")
		for i, x := range f.recs {
			if x["id"] == id {
				f.recs = append(f.recs[:i:i], f.recs[i+1:]...)
				send(map[string]any{"id": id})
				return
			}
		}
		w.WriteHeader(404)
		json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []map[string]any{{"code": 81044, "message": "gone"}}})
	default:
		w.WriteHeader(404)
	}
}

func (f *dcFakeCF) has(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, x := range f.recs {
		if x["id"] == id {
			return true
		}
	}
	return false
}

func dcReq(h http.HandlerFunc, method string, cookie *http.Cookie, form url.Values) *httptest.ResponseRecorder {
	target := "/x"
	var r *http.Request
	if method == http.MethodGet {
		r = httptest.NewRequest(method, target+"?"+form.Encode(), nil)
	} else {
		r = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	r.RemoteAddr = "198.51.100.1:1234"
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h(w, r)
	return w
}

type dcProfiles struct{ base string }

func (p dcProfiles) DNSProfiles() []dnscleanup.ProfileInfo {
	return []dnscleanup.ProfileInfo{{ID: "p1", Name: "Main", Provider: "cloudflare"}}
}
func (p dcProfiles) DNSProfileCreds(id string) (string, string, error) {
	return "cloudflare", `{"AuthToken":"t","BaseURL":"` + p.base + `"}`, nil
}

func TestDNSCleanupAPI(t *testing.T) {
	cf := &dcFakeCF{recs: []map[string]any{
		{"id": dcRec1, "type": "A", "name": "old.example.com", "content": "198.51.100.7", "ttl": 1},
		{"id": dcRec2, "type": "TXT", "name": "keep.example.com", "content": "hello", "ttl": 120},
	}}
	srv := httptest.NewServer(cf)
	defer srv.Close()

	sdb, err := db.NewDatabase(filepath.Join(t.TempDir(), "sys"), db.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	defer sdb.Close()
	var _ dnscleanup.DB = sdb // the system database is what the archive uses

	var audits []secaudit.Event
	var amu sync.Mutex
	svc, err := dnscleanup.New(dnscleanup.Config{DB: sdb, Vault: dnscleanup.NewVault(t.TempDir()), Profiles: dcProfiles{srv.URL + "/v4"},
		Audit: func(w dnscleanup.Who, ev, tg, out string, d map[string]string) {
			amu.Lock()
			audits = append(audits, secaudit.Event{Actor: w.Actor, Event: ev, Target: tg, Outcome: out, Detail: d})
			amu.Unlock()
		}})
	if err != nil {
		t.Fatal(err)
	}
	oldSvc := dnsCleanup
	dnsCleanup = svc
	oldAuth, oldProfile := authAgent, auth.ProfileAdmin
	auth.ProfileAdmin = auth.PasswordProfile{MemoryKiB: 64, Time: 1, Threads: 1}
	lg, _ := logger.NewFmtLogger()
	adb, err := db.NewDatabase(filepath.Join(t.TempDir(), "auth"), db.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	authAgent = auth.NewAuthenticationAgent("t", []byte("0123456789abcdef0123456789abcdef"), adb, false, lg, nil)
	authAgent.CreateUserAccount("root", "password-1", "")
	t.Cleanup(func() { dnsCleanup, authAgent, auth.ProfileAdmin = oldSvc, oldAuth, oldProfile; adb.Close() })
	lr := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(url.Values{"username": {"root"}, "password": {"password-1"}}.Encode()))
	lr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	lw := httptest.NewRecorder()
	authAgent.HandleLogin(lw, lr)
	var cookie *http.Cookie
	for _, c := range lw.Result().Cookies() {
		if c.Name == authAgent.SessionName && c.Value != "" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("no session")
	}

	// reading with GET only, writing with POST only
	if w := dcReq(HandleDNSCleanupApply, http.MethodGet, cookie, url.Values{}); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("apply by GET: %d", w.Code)
	}
	if w := dcReq(HandleDNSCleanupZones, http.MethodPost, cookie, url.Values{}); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("zones by POST: %d", w.Code)
	}
	// choose the credentials, list
	if w := dcReq(HandleDNSCleanupSource, http.MethodPost, cookie, url.Values{"id": {"acme:p1"}}); !strings.Contains(w.Body.String(), "OK") {
		t.Fatalf("source: %s", w.Body.String())
	}
	if w := dcReq(HandleDNSCleanupZones, http.MethodGet, cookie, url.Values{}); !strings.Contains(w.Body.String(), "example.com") {
		t.Fatalf("zones: %s", w.Body.String())
	}
	w := dcReq(HandleDNSCleanupRecords, http.MethodGet, cookie, url.Values{"zone": {dcZone}})
	if !strings.Contains(w.Body.String(), "old.example.com") || !strings.Contains(w.Body.String(), "no-site") {
		t.Fatalf("records: %s", w.Body.String())
	}
	if w := dcReq(HandleDNSCleanupState, http.MethodGet, cookie, url.Values{}); strings.Contains(w.Body.String(), `"AuthToken"`) || strings.Contains(w.Body.String(), `"t"`) && strings.Contains(w.Body.String(), "credentials") {
		t.Fatalf("state leaks credentials: %s", w.Body.String())
	}

	form := func(extra url.Values) url.Values {
		v := url.Values{"zone": {dcZone}, "mode": {"trash"}, "ids": {dcRec1}}
		for k, x := range extra {
			v[k] = x
		}
		return v
	}
	// plan changes nothing and gives the phrase
	w = dcReq(HandleDNSCleanupPlan, http.MethodPost, cookie, form(nil))
	var pl dnscleanup.Plan
	if err := json.Unmarshal(w.Body.Bytes(), &pl); err != nil || pl.Phrase != "trash 1 record" || !cf.has(dcRec1) {
		t.Fatalf("plan %s %v", w.Body.String(), err)
	}
	// wrong phrase, no password, wrong password, no session: nothing is deleted
	for name, f := range map[string]url.Values{
		"wrong phrase":   form(url.Values{"confirmtext": {"trash 2 records"}, "password": {"password-1"}}),
		"no password":    form(url.Values{"confirmtext": {"trash 1 record"}}),
		"wrong password": form(url.Values{"confirmtext": {"trash 1 record"}, "password": {"nope"}}),
	} {
		if w := dcReq(HandleDNSCleanupApply, http.MethodPost, cookie, f); !strings.Contains(w.Body.String(), "error") || !cf.has(dcRec1) {
			t.Fatalf("%s: %s", name, w.Body.String())
		}
	}
	if w := dcReq(HandleDNSCleanupApply, http.MethodPost, nil, form(url.Values{"confirmtext": {"trash 1 record"}, "password": {"password-1"}})); !strings.Contains(w.Body.String(), "signed-in") || !cf.has(dcRec1) {
		t.Fatalf("no session: %s", w.Body.String())
	}
	if w := dcReq(HandleDNSCleanupApply, http.MethodPost, cookie, form(url.Values{"mode": {"archive"}, "confirmtext": {"x"}, "password": {"password-1"}})); !strings.Contains(w.Body.String(), "mode") {
		t.Fatalf("bad mode: %s", w.Body.String())
	}
	if w := dcReq(HandleDNSCleanupApply, http.MethodPost, cookie, form(url.Values{"ids": {"../../zones"}, "confirmtext": {"trash 1 record"}, "password": {"password-1"}})); !strings.Contains(w.Body.String(), "not a valid") {
		t.Fatalf("bad id: %s", w.Body.String())
	}
	// the real thing
	w = dcReq(HandleDNSCleanupApply, http.MethodPost, cookie, form(url.Values{"confirmtext": {"Trash 1 Record"}, "password": {"password-1"}}))
	var res dnscleanup.ApplyResult
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || res.OK != 1 || cf.has(dcRec1) || !cf.has(dcRec2) {
		t.Fatalf("apply %s %v", w.Body.String(), err)
	}
	amu.Lock()
	var logged bool
	for _, a := range audits {
		if a.Event == "dnscleanup.record.trash" && a.Outcome == "ok" && a.Actor == "root" && a.Detail["name"] == "old.example.com" {
			logged = true
		}
		for _, v := range a.Detail {
			if strings.Contains(v, "password-1") {
				t.Fatalf("password in the audit log: %+v", a)
			}
		}
	}
	amu.Unlock()
	if !logged {
		t.Fatalf("no audit entry: %+v", audits)
	}

	// trash, export, restore
	w = dcReq(HandleDNSCleanupTrash, http.MethodGet, cookie, url.Values{})
	var tr struct {
		Entries []dnscleanup.Entry `json:"entries"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &tr); err != nil || len(tr.Entries) != 1 || tr.Entries[0].State != dnscleanup.StateDeleted {
		t.Fatalf("trash %s", w.Body.String())
	}
	w = dcReq(HandleDNSCleanupExport, http.MethodGet, cookie, url.Values{"format": {"csv"}})
	if !strings.HasPrefix(w.Header().Get("Content-Type"), "text/csv") || !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") || !strings.Contains(w.Body.String(), "old.example.com") {
		t.Fatalf("export %v %s", w.Header(), w.Body.String())
	}
	w = dcReq(HandleDNSCleanupRestore, http.MethodPost, cookie, url.Values{"ids": {tr.Entries[0].ID}})
	var rr dnscleanup.RestoreResult
	if err := json.Unmarshal(w.Body.Bytes(), &rr); err != nil || rr.OK != 1 || !cf.has("bbbbbbbbbbbbbbbbbbbbbbbbbbbb0099") {
		t.Fatalf("restore %s %v", w.Body.String(), err)
	}

	// removing from the trash needs the phrase and the password
	rm := func(extra url.Values) string {
		v := url.Values{"ids": {tr.Entries[0].ID}}
		for k, x := range extra {
			v[k] = x
		}
		return dcReq(HandleDNSCleanupTrashRemove, http.MethodPost, cookie, v).Body.String()
	}
	if b := rm(url.Values{"password": {"password-1"}}); !strings.Contains(b, "type the words") {
		t.Fatalf("no phrase: %s", b)
	}
	if b := rm(url.Values{"confirmtext": {"remove from trash"}, "password": {"bad"}}); !strings.Contains(b, "error") || len(svc.Trash()) != 1 {
		t.Fatalf("bad password: %s", b)
	}
	if b := rm(url.Values{"confirmtext": {"remove from trash"}, "password": {"password-1"}}); !strings.Contains(b, `"removed":1`) || len(svc.Trash()) != 0 {
		t.Fatalf("remove: %s", b)
	}

	// retention: a bad value is refused, the answer for "needs confirmation" carries the count
	if b := dcReq(HandleDNSCleanupRetention, http.MethodPost, cookie, url.Values{"days": {"abc"}}).Body.String(); !strings.Contains(b, "error") {
		t.Fatalf("retention: %s", b)
	}
	if b := dcReq(HandleDNSCleanupRetention, http.MethodPost, cookie, url.Values{"days": {"7"}}).Body.String(); !strings.Contains(b, `"ok":true`) || svc.Settings().RetentionDays != 7 {
		t.Fatalf("retention 7: %s", b)
	}
}

func TestDNSCleanupClosedForViewers(t *testing.T) {
	for _, p := range []string{"/api/dnscleanup/state", "/api/dnscleanup/records", "/api/dnscleanup/trash", "/api/dnscleanup/export"} {
		if auth.ViewerAllowed(http.MethodGet, p) {
			t.Errorf("viewer may read %s", p)
		}
	}
}

func TestDNSCleanupTokenVaultNeverExported(t *testing.T) {
	if !skipFullExport("dnscleanup/token.sealed") || !skipFullExport("dnscleanup/dnscleanup.key") {
		t.Fatal("the DNS token must stay out of the full backup")
	}
}
