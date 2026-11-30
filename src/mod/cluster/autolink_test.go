package cluster

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheTractorHacker/dunree/mod/cluster/vip"
)

// linkRig is a main server behind TLS (like the admin port with -webui_tls) and a second server that is still on its own.
type linkRig struct {
	t                 *testing.T
	primary, follower *Manager
	pDir, fDir        string
	srv               *httptest.Server
	fp                string
	hits              atomic.Int32
	mu                sync.Mutex
	lastJoinBody      []byte
	tamper            func([]byte) []byte
	clock             *fakeClock
}

func newLinkRig(t *testing.T) *linkRig {
	t.Helper()
	r := &linkRig{t: t, pDir: t.TempDir(), fDir: t.TempDir(), clock: &fakeClock{t: time.Now()}}
	os.MkdirAll(filepath.Join(r.pDir, "proxy"), 0o755)
	os.WriteFile(filepath.Join(r.pDir, "proxy", "main.example.com.config"), []byte(`{"from":"main"}`), 0o644)
	os.WriteFile(filepath.Join(r.pDir, "trusted_proxies.json"), []byte(`[]`), 0o644)
	os.MkdirAll(filepath.Join(r.fDir, "proxy"), 0o755)
	os.WriteFile(filepath.Join(r.fDir, "proxy", "mine.example.com.config"), []byte(`{"from":"backup"}`), 0o644)
	var err error
	r.primary, err = NewManager(Options{ConfDir: r.pDir, NodeID: "main-1", NodeName: "main", Version: "1.0", Now: r.clock.Now,
		HubFingerprint: func() string { return r.fp }, AdminPort: func() string { return ":3000" }})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(SnapshotPath, r.primary.SyncHandler())
	mux.Handle(HeartbeatPath, r.primary.SyncHandler())
	mux.HandleFunc(JoinPath, func(w http.ResponseWriter, req *http.Request) {
		r.hits.Add(1)
		rec := httptest.NewRecorder()
		r.primary.JoinHandler().ServeHTTP(rec, req)
		body := rec.Body.Bytes()
		r.mu.Lock()
		r.lastJoinBody = append([]byte{}, body...)
		tam := r.tamper
		r.mu.Unlock()
		if tam != nil && rec.Code == 200 {
			body = tam(body)
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		w.Write(body)
	})
	r.srv = httptest.NewTLSServer(mux)
	t.Cleanup(r.srv.Close)
	t.Cleanup(r.primary.Stop)
	sum := sha256.Sum256(r.srv.Certificate().Raw)
	r.fp = hex.EncodeToString(sum[:])
	r.follower, err = NewManager(Options{ConfDir: r.fDir, NodeID: "backup-1", NodeName: "backup", Version: "1.0"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.follower.Stop)
	return r
}

func (r *linkRig) fpPlain() string {
	sum := sha256.Sum256(r.srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

func hexColons(h string) string {
	var parts []string
	for i := 0; i+2 <= len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

func (r *linkRig) makePrimary() {
	r.t.Helper()
	r.drop(r.primary, "primary", `{"v":1,"action":"primary","rid":"aabbccddee01"}`)
	if res, _ := r.primary.LastLinkResult(); res.Status != "ok" || r.primary.Role() != RolePrimary {
		r.t.Fatalf("primary: %+v role %s", res, r.primary.Role())
	}
}

// drop writes a request file the way the script does (0600) and lets Dunree look.
func (r *linkRig) drop(m *Manager, name, content string) {
	r.t.Helper()
	if err := m.EnsureAutolinkDir(); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.autolinkDir(), name+".request"), []byte(content), 0o600); err != nil {
		r.t.Fatal(err)
	}
	m.AutolinkTick()
}

func (r *linkRig) joinJSON(rid, code, fp string) string {
	b, _ := json.Marshal(linkRequest{V: 1, Action: "join", RID: rid, URL: r.srv.URL, FP: fp, Code: code})
	return string(b)
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if f() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out: %s", what)
}

func TestJoinCodeShapeReuseAndRole(t *testing.T) {
	r := newLinkRig(t)
	if _, _, err := r.primary.MintJoinCode(); err == nil {
		t.Fatal("a server that is not the main server made a code")
	}
	r.makePrimary()
	c1, exp, err := r.primary.MintJoinCode()
	if err != nil || !reJoinCode.MatchString(c1) {
		t.Fatalf("%q %v", c1, err)
	}
	if d := exp.Sub(r.clock.Now()); d != joinCodeTTL {
		t.Errorf("lifetime %v", d)
	}
	if c2, _, _ := r.primary.MintJoinCode(); c2 != c1 {
		t.Error("a fresh code was replaced")
	}
	r.clock.Add(13 * time.Minute) // under 3 minutes left: a new one
	if c3, _, _ := r.primary.MintJoinCode(); c3 == c1 {
		t.Error("an almost expired code was handed out again")
	}
	if strings.Contains(string(mustRead(t, filepath.Join(r.pDir, "cluster.json"))), "DJ1-") {
		t.Error("the code was written to disk")
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestJoinExchangeReturnsTheSecretOnlySealed(t *testing.T) {
	r := newLinkRig(t)
	r.makePrimary()
	code, _, _ := r.primary.MintJoinCode()
	got, err := r.follower.joinExchange(context.Background(), r.srv.URL, r.fp, code)
	if err != nil {
		t.Fatal(err)
	}
	if got != r.primary.secret() {
		t.Fatal("the follower did not get the cluster secret")
	}
	r.mu.Lock()
	body := string(r.lastJoinBody)
	r.mu.Unlock()
	if strings.Contains(body, got) || strings.Contains(body, code) {
		t.Fatalf("secret or code in the clear: %s", body)
	}
}

func TestJoinCodeIsSingleUse(t *testing.T) {
	r := newLinkRig(t)
	r.makePrimary()
	code, _, _ := r.primary.MintJoinCode()
	if _, err := r.follower.joinExchange(context.Background(), r.srv.URL, r.fp, code); err != nil {
		t.Fatal(err)
	}
	if r.primary.JoinCodeLive() {
		t.Error("the code lives after use")
	}
	if _, err := r.follower.joinExchange(context.Background(), r.srv.URL, r.fp, code); err != errJoinNotFound {
		t.Fatalf("second use: %v", err)
	}
}

func TestJoinCodeExpires(t *testing.T) {
	r := newLinkRig(t)
	r.makePrimary()
	code, _, _ := r.primary.MintJoinCode()
	r.clock.Add(joinCodeTTL + time.Second)
	if r.primary.JoinCodeLive() {
		t.Fatal("live after 15 minutes")
	}
	if _, err := r.follower.joinExchange(context.Background(), r.srv.URL, r.fp, code); err != errJoinNotFound {
		t.Fatalf("expired code: %v", err)
	}
}

func TestJoinWrongCodesDoNotCancelTheRealOne(t *testing.T) {
	r := newLinkRig(t)
	r.makePrimary()
	code, _, _ := r.primary.MintJoinCode()
	wrong := "DJ1-" + strings.Repeat("0", 26)
	for i := 0; i < 8; i++ {
		if _, err := r.follower.joinExchange(context.Background(), r.srv.URL, r.fp, wrong); err != errJoinRejected && err != errJoinRate {
			t.Fatalf("try %d: %v", i, err)
		}
	}
	if !r.primary.JoinCodeLive() {
		t.Fatal("wrong tries cancelled the code")
	}
	r.primary.link.limiter = NewRateLimiter(1000, time.Minute)
	r.primary.link.wrong = nil
	if _, err := r.follower.joinExchange(context.Background(), r.srv.URL, r.fp, code); err != nil {
		t.Fatalf("the real code failed after wrong tries: %v", err)
	}
}

func TestJoinGlobalWrongCapAnswers429NotCancel(t *testing.T) {
	r := newLinkRig(t)
	r.makePrimary()
	code, _, _ := r.primary.MintJoinCode()
	r.primary.link.limiter = NewRateLimiter(1000, time.Minute)
	wrong := "DJ1-" + strings.Repeat("0", 26)
	for i := 0; i < joinWrongPerMin; i++ {
		if _, err := r.follower.joinExchange(context.Background(), r.srv.URL, r.fp, wrong); err != errJoinRejected {
			t.Fatalf("try %d: %v", i, err)
		}
	}
	if _, err := r.follower.joinExchange(context.Background(), r.srv.URL, r.fp, code); err != errJoinRate {
		t.Fatalf("over the cap: %v", err)
	}
	if !r.primary.JoinCodeLive() {
		t.Fatal("the cap cancelled the code")
	}
	r.clock.Add(61 * time.Second)
	if _, err := r.follower.joinExchange(context.Background(), r.srv.URL, r.fp, code); err != nil {
		t.Fatalf("after a minute: %v", err)
	}
}

func TestJoinCodeOnlyWorksFromTheBackupAddress(t *testing.T) {
	r := newLinkRig(t)
	r.makePrimary()
	code, _, _ := r.primary.MintJoinCodeFor("203.0.113.7")
	if _, err := r.follower.joinExchange(context.Background(), r.srv.URL, r.fp, code); err != errJoinNotFound {
		t.Fatalf("join from another address: %v", err)
	}
	if !r.primary.JoinCodeLive() {
		t.Fatal("a stranger's try used the code up")
	}
	code2, _, _ := r.primary.MintJoinCodeFor("127.0.0.9") //same /24 as the test client 127.0.0.1
	if code2 == code {
		t.Fatal("a code made for another address was shown again")
	}
	if _, err := r.follower.joinExchange(context.Background(), r.srv.URL, r.fp, code2); err != nil {
		t.Fatalf("join from the same network: %v", err)
	}
}

func TestJoinCodeDiesWithTheRole(t *testing.T) {
	r := newLinkRig(t)
	r.makePrimary()
	r.primary.MintJoinCode()
	r.primary.link.opMu.Lock()
	r.primary.doLeave(linkRequest{})
	r.primary.link.opMu.Unlock()
	if r.primary.JoinCodeLive() {
		t.Fatal("code alive after leave")
	}
	r.primary.MintJoinCode()
	role := RoleStandalone
	if err := r.primary.Update(ConfigUpdate{Role: &role}); err != nil {
		t.Fatal(err)
	}
	r.primary.doPrimary()
	if r.primary.JoinCodeLive() {
		t.Fatal("old code alive again after the role came back")
	}
}

func TestJoinWrongFingerprintSendsNothing(t *testing.T) {
	r := newLinkRig(t)
	r.makePrimary()
	code, _, _ := r.primary.MintJoinCode()
	bad := strings.Repeat("ab", 32)
	_, err := r.follower.joinExchange(context.Background(), r.srv.URL, bad, code)
	if err != errJoinCert {
		t.Fatalf("got %v", err)
	}
	if r.hits.Load() != 0 {
		t.Errorf("the request reached the server %d times although the certificate did not match", r.hits.Load())
	}
	if !r.primary.JoinCodeLive() {
		t.Error("the code was used up by a failed check")
	}
	// no fingerprint, plain http: refused before any connection
	if _, err := r.follower.joinExchange(context.Background(), r.srv.URL, "", code); err != errJoinNeedTLS {
		t.Errorf("no fingerprint: %v", err)
	}
	if _, err := parseLinkURL("http://192.0.2.1:8000"); err == nil {
		t.Error("plain http was accepted")
	}
}

func TestJoinTamperedAnswerIsRefused(t *testing.T) {
	r := newLinkRig(t)
	r.makePrimary()
	for name, tam := range map[string]func([]byte) []byte{
		"flipped byte": func(b []byte) []byte {
			var jr joinResp
			json.Unmarshal(b, &jr)
			raw := []byte(jr.Sealed)
			i := len(raw) / 2
			if raw[i] == 'A' {
				raw[i] = 'B'
			} else {
				raw[i] = 'A'
			}
			jr.Sealed = string(raw)
			out, _ := json.Marshal(jr)
			return out
		},
		"garbage":       func([]byte) []byte { return []byte("nope") },
		"empty sealed":  func([]byte) []byte { return []byte(`{"v":1,"sealed":""}`) },
		"plain secret":  func([]byte) []byte { return []byte(`{"v":1,"sealed":"` + "AAAA" + `"}`) },
		"wrong version": func([]byte) []byte { return []byte(`{"v":2,"sealed":"AAAA"}`) },
	} {
		t.Run(name, func(t *testing.T) {
			code, _, _ := r.primary.MintJoinCode()
			r.mu.Lock()
			r.tamper = tam
			r.mu.Unlock()
			_, err := r.follower.joinExchange(context.Background(), r.srv.URL, r.fp, code)
			if err != errJoinBadAnswer {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestJoinAnswerOfAnotherExchangeIsRefused(t *testing.T) {
	r := newLinkRig(t)
	r.makePrimary()
	code, _, _ := r.primary.MintJoinCode()
	if _, err := r.follower.joinExchange(context.Background(), r.srv.URL, r.fp, code); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	old := append([]byte{}, r.lastJoinBody...)
	r.tamper = func([]byte) []byte { return old } //a recorded answer played back
	r.mu.Unlock()
	code2, _, _ := r.primary.MintJoinCode()
	if _, err := r.follower.joinExchange(context.Background(), r.srv.URL, r.fp, code2); err != errJoinBadAnswer {
		t.Fatalf("replayed answer: %v", err)
	}
}

func TestJoinEndpointHidesItselfAndLimitsRate(t *testing.T) {
	r := newLinkRig(t)
	post := func(body string) int {
		req := httptest.NewRequest("POST", JoinPath, strings.NewReader(body))
		req.RemoteAddr = "192.0.2.9:1234"
		w := httptest.NewRecorder()
		r.primary.handleJoin(w, req)
		return w.Code
	}
	if c := post("{}"); c != 404 {
		t.Errorf("standalone: %d", c)
	}
	r.makePrimary()
	if c := post("{}"); c != 404 {
		t.Errorf("no code live: %d", c)
	}
	r.primary.MintJoinCode()
	get := httptest.NewRecorder()
	r.primary.handleJoin(get, httptest.NewRequest("GET", JoinPath, nil))
	if get.Code != 405 {
		t.Errorf("GET: %d", get.Code)
	}
	if c := post("{}"); c != 400 {
		t.Errorf("bad body: %d", c)
	}
	big := `{"v":1,"node":"x","nonce":"` + strings.Repeat("a", 5000) + `"}`
	if c := post(big); c != 400 {
		t.Errorf("big body: %d", c)
	}
	got429 := false
	for i := 0; i < 30; i++ {
		if post("{}") == 429 {
			got429 = true
		}
	}
	if !got429 {
		t.Error("no rate limit")
	}
}

func TestLinkFlowMakesPrimaryThenFollowerWithBackupAndSync(t *testing.T) {
	r := newLinkRig(t)
	r.makePrimary()
	res, _ := r.primary.LastLinkResult()
	if res.RID != "aabbccddee01" || strings.Contains(res.Message, r.primary.secret()) {
		t.Fatalf("result %+v", res)
	}
	// the request file is gone and the result holds no secret
	if _, err := os.Stat(filepath.Join(r.primary.autolinkDir(), "primary.request")); err == nil {
		t.Error("the request file stayed")
	}
	rb, _ := os.ReadFile(filepath.Join(r.primary.autolinkDir(), autolinkResult))
	if strings.Contains(string(rb), r.primary.secret()) {
		t.Error("secret in result.json")
	}
	// idempotent
	r.drop(r.primary, "primary", `{"v":1,"action":"primary","rid":"aabbccddee02"}`)
	if res, _ := r.primary.LastLinkResult(); res.Status != "ok" || res.RID != "aabbccddee02" {
		t.Errorf("second primary: %+v", res)
	}

	code, _, _ := r.primary.MintJoinCode()
	r.drop(r.follower, "join", r.joinJSON("aabbccddee03", code, r.fp))
	res, _ = r.follower.LastLinkResult()
	if res.Status != "ok" {
		t.Fatalf("join: %+v", res)
	}
	if strings.Contains(res.Message, code) || strings.Contains(res.Message, r.primary.secret()) {
		t.Error("secret or code in the result")
	}
	if r.follower.Role() != RoleFollower || r.follower.secret() != r.primary.secret() {
		t.Fatalf("follower: %s", r.follower.Role())
	}
	cfg := r.follower.Config()
	if cfg.PrimaryURL != r.srv.URL || cfg.PrimaryFingerprint != r.fp {
		t.Errorf("config %+v", cfg)
	}
	// the old settings were saved BEFORE the first sync replaced them
	bi := r.follower.BackupInfo()
	if !bi.Exists {
		t.Fatal("no backup")
	}
	fi, _ := os.Stat(filepath.Join(r.follower.backupsDir(), r.follower.loadSaved().Backup))
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("backup mode %v", fi.Mode().Perm())
	}
	p, oldCfg, err := r.follower.readBackup(r.follower.loadSaved().Backup)
	if err != nil || len(p.Files) != 1 || p.Files[0].Path != "proxy/mine.example.com.config" || string(p.Files[0].Data) != `{"from":"backup"}` {
		t.Fatalf("backup content: %+v %v", p, err)
	}
	_ = oldCfg
	// the first sync copies the main server's files and replaces the own ones
	waitFor(t, "first sync", func() bool { return r.follower.Status().AppliedVersion > 0 })
	if _, err := os.Stat(filepath.Join(r.fDir, "proxy", "main.example.com.config")); err != nil {
		t.Error("main server's rule not copied")
	}
	if _, err := os.Stat(filepath.Join(r.fDir, "proxy", "mine.example.com.config")); err == nil {
		t.Error("the follower's own rule survived the sync")
	}
	// sync table: everything the main server shares is synced, certificates and settings are not shared
	items := r.follower.syncItemsNow()
	state := map[string]string{}
	for _, it := range items {
		state[it.ID] = it.State
	}
	if state["proxy"] != ItemSynced || state["certs"] != ItemNotSent || state["settings"] != ItemNotSent {
		t.Errorf("items: %+v", items)
	}
	// a change made on this server shows up as different, with a plain reason
	os.WriteFile(filepath.Join(r.fDir, "proxy", "main.example.com.config"), []byte(`{"from":"edited"}`), 0o644)
	for _, it := range r.follower.syncItemsNow() {
		if it.ID == "proxy" && (it.State != ItemDiffer || it.Differ != 1 || it.Reason == "") {
			t.Errorf("edited: %+v", it)
		}
	}
	os.WriteFile(filepath.Join(r.fDir, "proxy", "main.example.com.config"), []byte(`{"from":"main"}`), 0o644)

	// linking again with a fresh code keeps the FIRST backup
	first := r.follower.loadSaved().Backup
	code2, _, _ := r.primary.MintJoinCode()
	r.drop(r.follower, "join", r.joinJSON("aabbccddee04", code2, r.fp))
	if res, _ := r.follower.LastLinkResult(); res.Status != "ok" {
		t.Fatalf("relink: %+v", res)
	}
	if r.follower.loadSaved().Backup != first {
		t.Error("linking again replaced the saved original settings")
	}

	// turn off: standalone again, secret gone, then restore
	r.drop(r.follower, "leave", `{"v":1,"action":"leave","rid":"aabbccddee05"}`)
	if res, _ := r.follower.LastLinkResult(); res.Status != "ok" || r.follower.Role() != RoleStandalone {
		t.Fatalf("leave: %+v role %s", res, r.follower.Role())
	}
	if r.follower.secret() != "" || r.follower.Config().PrimaryURL != "" {
		t.Error("the link left the secret or the address behind")
	}
	r.drop(r.follower, "leave", `{"v":1,"action":"leave","rid":"aabbccddee06"}`)
	if res, _ := r.follower.LastLinkResult(); res.Status != "ok" {
		t.Errorf("leave twice: %+v", res)
	}
	if err := r.follower.RestoreLinkBackup(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(r.fDir, "proxy", "mine.example.com.config")); err != nil || string(b) != `{"from":"backup"}` {
		t.Errorf("restore: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(r.fDir, "proxy", "main.example.com.config")); err == nil {
		t.Error("the main server's rule stayed after the restore")
	}
}

func TestRelinkAfterLeaveKeepsTheOriginalBackup(t *testing.T) {
	r := newLinkRig(t)
	r.makePrimary()
	code, _, _ := r.primary.MintJoinCode()
	r.drop(r.follower, "join", r.joinJSON("aabbccddee03", code, r.fp))
	waitFor(t, "first sync", func() bool { return r.follower.Status().AppliedVersion > 0 })
	first := r.follower.loadSaved()
	r.drop(r.follower, "leave", `{"v":1,"action":"leave","rid":"aabbccddee05"}`)
	code2, _, _ := r.primary.MintJoinCode()
	r.drop(r.follower, "join", r.joinJSON("aabbccddee06", code2, r.fp))
	if res, _ := r.follower.LastLinkResult(); res.Status != "ok" {
		t.Fatalf("relink: %+v", res)
	}
	now := r.follower.loadSaved()
	if now.Backup != first.Backup || now.PrevRole != first.PrevRole || now.PrevSecret != first.PrevSecret {
		t.Fatalf("the second link replaced the original backup: %+v -> %+v", first, now)
	}
	r.drop(r.follower, "leave", `{"v":1,"action":"leave","rid":"aabbccddee07"}`)
	if err := r.follower.RestoreLinkBackup(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(r.fDir, "proxy", "mine.example.com.config")); err != nil || string(b) != `{"from":"backup"}` {
		t.Errorf("the original settings did not come back: %q %v", b, err)
	}
}

func TestLinkJoinFailureKeepsTheServerAsItWas(t *testing.T) {
	r := newLinkRig(t)
	r.makePrimary()
	code, _, _ := r.primary.MintJoinCode()
	r.drop(r.follower, "join", r.joinJSON("aabbccddee07", code, strings.Repeat("cd", 32)))
	res, _ := r.follower.LastLinkResult()
	if res.Status != "error" || res.Code != "certificate" || res.Message == "" {
		t.Fatalf("%+v", res)
	}
	if r.follower.Role() != RoleStandalone || r.follower.BackupInfo().Exists {
		t.Error("a failed link changed this server")
	}
	if _, err := os.Stat(filepath.Join(r.fDir, "proxy", "mine.example.com.config")); err != nil {
		t.Error("own rule lost")
	}
}

func TestLinkRoleConflicts(t *testing.T) {
	r := newLinkRig(t)
	r.makePrimary()
	code, _, _ := r.primary.MintJoinCode()
	// the main server cannot also follow
	r.drop(r.primary, "join", r.joinJSON("aabbccddee08", code, r.fp))
	if res, _ := r.primary.LastLinkResult(); res.Status != "error" || res.Code != "busy" {
		t.Errorf("primary joins: %+v", res)
	}
	// a follower cannot become the main server
	r.drop(r.follower, "join", r.joinJSON("aabbccddee09", code, r.fp))
	r.drop(r.follower, "primary", `{"v":1,"action":"primary","rid":"aabbccddee0a"}`)
	if res, _ := r.follower.LastLinkResult(); res.Status != "error" || r.follower.Role() != RoleFollower {
		t.Errorf("follower made primary: %+v", res)
	}
	// a primary made by hand is not switched off by a leave
	hand, _ := NewManager(Options{ConfDir: t.TempDir(), NodeID: "h", Version: "1.0"})
	t.Cleanup(hand.Stop)
	role, sec := RolePrimary, testSecret
	hand.Update(ConfigUpdate{Role: &role, Secret: &sec})
	r.drop(hand, "leave", `{"v":1,"action":"leave","rid":"aabbccddee0b"}`)
	if res, _ := hand.LastLinkResult(); res.Code != "kept" || hand.Role() != RolePrimary {
		t.Errorf("hand made primary: %+v", res)
	}
}

func TestLinkRequestFilesAreChecked(t *testing.T) {
	r := newLinkRig(t)
	m := r.follower
	m.EnsureAutolinkDir()
	dir := m.autolinkDir()
	req := filepath.Join(dir, "primary.request")
	body := `{"v":1,"action":"primary","rid":"aabbccddee10"}`
	expect := func(what, code string) {
		t.Helper()
		m.AutolinkTick()
		res, _ := m.LastLinkResult()
		if res.Status != "error" || res.Code != code {
			t.Errorf("%s: %+v", what, res)
		}
		if m.Role() != RoleStandalone {
			t.Errorf("%s: the request was acted on", what)
		}
		if _, err := os.Lstat(req); err == nil {
			t.Errorf("%s: the file stayed", what)
		}
		os.Remove(filepath.Join(dir, autolinkResult))
	}
	// readable by others
	os.WriteFile(req, []byte(body), 0o644)
	os.Chmod(req, 0o644)
	expect("mode 0644", "bad-file")
	// a link
	target := filepath.Join(t.TempDir(), "elsewhere")
	os.WriteFile(target, []byte(body), 0o600)
	os.Symlink(target, req)
	expect("symlink", "bad-file")
	// too large
	os.WriteFile(req, []byte(body+strings.Repeat(" ", linkRequestMax)), 0o600)
	expect("large", "bad-file")
	// too old
	os.WriteFile(req, []byte(body), 0o600)
	old := time.Now().Add(-11 * time.Minute)
	os.Chtimes(req, old, old)
	expect("old", "expired")
	// wrong name for the action
	os.WriteFile(req, []byte(`{"v":1,"action":"leave","rid":"aabbccddee10"}`), 0o600)
	expect("action does not match the file", "bad-file")
	// not json, bad request id
	os.WriteFile(req, []byte(`primary please`), 0o600)
	expect("not json", "bad-file")
	os.WriteFile(req, []byte(`{"v":1,"action":"primary","rid":"../../etc"}`), 0o600)
	expect("bad id", "bad-file")
	// the folder itself must be closed to others: nothing is read from an open folder
	os.Chmod(dir, 0o755)
	os.WriteFile(req, []byte(body), 0o600)
	m.AutolinkTick()
	if _, err := os.Stat(req); err != nil || m.Role() != RoleStandalone {
		t.Error("a request in an open folder was used")
	}
	os.Chmod(dir, 0o700)
	os.Remove(req)
	// dot files (the script's temporary file) are never read
	os.WriteFile(filepath.Join(dir, ".link.aabbccddee10"), []byte(body), 0o600)
	m.AutolinkTick()
	if m.Role() != RoleStandalone {
		t.Error("a temporary file was used")
	}
}

func TestLinkFilesNeverHoldTheSecret(t *testing.T) {
	r := newLinkRig(t)
	r.makePrimary()
	code, _, _ := r.primary.MintJoinCode()
	r.drop(r.follower, "join", r.joinJSON("aabbccddee20", code, r.fp))
	secret := r.primary.secret()
	for _, dir := range []string{r.primary.autolinkDir(), r.follower.autolinkDir()} {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
			if bytes.Contains(b, []byte(secret)) || bytes.Contains(b, []byte(code)) {
				t.Errorf("%s holds the secret or the code", e.Name())
			}
		}
	}
	waitFor(t, "sync", func() bool { return r.follower.Status().AppliedVersion > 0 })
	ev, _ := json.Marshal(r.primary.Events(50, 0))
	ev2, _ := json.Marshal(r.follower.Events(50, 0))
	for _, b := range [][]byte{ev, ev2} {
		if bytes.Contains(b, []byte(secret)) || bytes.Contains(b, []byte(code)) {
			t.Error("the history holds the secret or the code")
		}
	}
}

func TestProbePrimaryAndFleetPort(t *testing.T) {
	r := newLinkRig(t)
	ctx := context.Background()
	// not a main server yet: 404
	if p := r.follower.ProbePrimary(ctx, r.srv.URL, r.fp); p.OK || p.Kind != "not-primary" || p.Fix == "" {
		t.Errorf("standalone: %+v", p)
	}
	r.makePrimary()
	if p := r.follower.ProbePrimary(ctx, r.srv.URL, r.fp); !p.OK || p.Kind != "primary" {
		t.Errorf("primary: %+v", p)
	}
	if p := r.follower.ProbePrimary(ctx, r.srv.URL, strings.Repeat("ab", 32)); p.OK || p.Kind != "certificate" {
		t.Errorf("wrong pin: %+v", p)
	}
	if p := r.follower.ProbePrimary(ctx, r.srv.URL, ""); p.OK || p.Kind != "certificate" {
		t.Errorf("self-signed without pin: %+v", p)
	}
	if p := r.follower.ProbePrimary(ctx, "ftp://x", ""); p.Kind != "bad-address" {
		t.Errorf("bad: %+v", p)
	}
	// the Fleet port: a listener that answers like the Fleet endpoints (404 for the snapshot path)
	fleet := httptest.NewServer(http.NotFoundHandler())
	defer fleet.Close()
	u, _ := url.Parse(fleet.URL)
	m2, _ := NewManager(Options{ConfDir: t.TempDir(), NodeID: "f", Version: "1.0", FleetPort: func() string { return ":" + u.Port() }})
	if p := m2.ProbePrimary(ctx, fleet.URL, ""); p.OK || p.Kind != "fleet-port" || !strings.Contains(p.Text, "Fleet port") {
		t.Errorf("fleet port: %+v", p)
	}
	if !m2.LooksLikeFleetPort("https://10.0.0.1:8010") || m2.LooksLikeFleetPort("https://10.0.0.1:8000") {
		t.Error("port 8010 heuristic")
	}
	if p := m2.ProbePrimary(ctx, "http://127.0.0.1:1", ""); p.Kind != "unreachable" {
		t.Errorf("closed port: %+v", p)
	}
	// 8010 closed: still the Fleet port hint
	if p := m2.ProbePrimary(ctx, "http://127.0.0.1:8010", ""); p.Kind != "fleet-port" && p.Kind != "unreachable" {
		t.Errorf("8010: %+v", p)
	}
}

func TestFollowerSyncFailureNamesTheNotFoundAddress(t *testing.T) {
	code, text, fix := syncFailure("primary not found at this address (HTTP 404): check the address and port, and that it is the main server's admin page")
	if code != "notfound" || !strings.Contains(fix, "Fleet port") {
		t.Errorf("%s %s %s", code, text, fix)
	}
}

func TestVIPLinkOptionsPlainReasons(t *testing.T) {
	r := newLinkRig(t)
	s := vip.Defaults(false)
	s.Enabled, s.VIP, s.Prefix = true, "192.0.2.10", 24
	s.Members = []vip.Member{{Label: "node-a", Address: "192.0.2.11", Priority: 150}, {Label: "node-b", Address: "192.0.2.12", Priority: 100}}
	info := VIPLinkInfo{}
	env := &vip.Env{Interfaces: hostWith("192.0.2.11/24")}
	opts := r.primary.vipLinkOpts(&s, nil, env, &info)
	// the backup script of a server that is not the main server yet
	if got := opts.Link("Backup server", "192.0.2.12", "192.0.2.11"); got != nil || !strings.Contains(info.Reason, "first") {
		t.Errorf("not primary yet: %+v %q", got, info.Reason)
	}
	// the main script links the main server itself
	if got := opts.Link("Main server", "192.0.2.11", "192.0.2.11"); got == nil || got.Mode != "primary" {
		t.Errorf("main: %+v", got)
	}
	r.makePrimary()
	got := opts.Link("Backup server", "192.0.2.12", "192.0.2.11")
	if got == nil || got.Mode != "follower" || got.URL != "https://192.0.2.11:3000" || got.FP != r.fp || !reJoinCode.MatchString(got.Code) {
		t.Fatalf("backup: %+v (%s)", got, info.Reason)
	}
	if info.ExpiresAt == 0 || info.Mode != "follower" {
		t.Errorf("info %+v", info)
	}
	// the admin certificate's fingerprint is shown as AB:CD:... upper case: the script gets plain lower case hex
	r.fp = strings.ToUpper(hexColons(r.fpPlain()))
	if got := opts.Link("Backup server", "192.0.2.12", "192.0.2.11"); got == nil || got.FP != r.fpPlain() {
		t.Fatalf("colon fingerprint: %+v (%s)", got, info.Reason)
	}
	r.fp = r.fpPlain()
	// from the backup's page: no code can be made there
	if got := opts.Link("Backup server", "192.0.2.11", "192.0.2.99"); got != nil || info.Reason == "" {
		t.Errorf("wrong page: %+v", got)
	}
	// plain http on the admin port: no link, and why
	r.fp = ""
	if got := opts.Link("Backup server", "192.0.2.12", "192.0.2.11"); got != nil || !strings.Contains(info.Reason, "https") {
		t.Errorf("http: %+v %q", got, info.Reason)
	}
}

// The background loop itself (not only AutolinkTick) picks up a request: at start and every two seconds.
func TestBackgroundLoopPicksUpRequests(t *testing.T) {
	dir := t.TempDir()
	m, err := NewManager(Options{ConfDir: dir, NodeID: "loop-1", Version: "1.0"})
	if err != nil {
		t.Fatal(err)
	}
	// a request that was left while Dunree was not running is handled at start
	if err := m.EnsureAutolinkDir(); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(m.autolinkDir(), "primary.request"), []byte(`{"v":1,"action":"primary","rid":"aabbccddee40"}`), 0o600)
	m.Start()
	t.Cleanup(m.Stop)
	waitFor(t, "request handled at start", func() bool { r, ok := m.LastLinkResult(); return ok && r.RID == "aabbccddee40" && r.Status == "ok" })
	if m.Role() != RolePrimary {
		t.Fatal("not primary")
	}
	// a request that arrives later is found by the ticker
	os.WriteFile(filepath.Join(m.autolinkDir(), "leave.request"), []byte(`{"v":1,"action":"leave","rid":"aabbccddee41"}`), 0o600)
	waitFor(t, "request handled by the ticker", func() bool { r, ok := m.LastLinkResult(); return ok && r.RID == "aabbccddee41" })
}
