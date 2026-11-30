package cluster

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/cluster/vip"
)

func TestFallbackNeverEndsInCannotTellWithoutAReason(t *testing.T) {
	cases := []struct {
		name    string
		role    string
		running bool
		held    bool
		linked  string
		level   string
		title   string
		reason  string
	}{
		{"stopped", RoleFollower, false, false, "follower", LevelAttention, "Working, but one thing needs you", "keepalived is stopped on this server"},
		{"follower stands ready", RoleFollower, true, false, "follower", LevelOK, "Everything is working", ""},
		{"primary stands by", RolePrimary, true, false, "primary", LevelOK, "Everything is working", ""},
		{"holds the address", RoleFollower, true, true, "follower", LevelOK, "Everything is working", ""},
		{"not linked", RoleStandalone, true, false, "none", LevelAttention, "Working, but one thing needs you", "not linked"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, h, ml := resetMgr(t, c.role, false, nil)
			os.WriteFile(h.paths().MarkerFile, []byte("fingerprint=0123abcd\nmember=192.0.2.12\nvip=192.0.2.10\npeers=192.0.2.11\nlinked="+c.linked+"\n"), 0o644)
			if c.role == RoleFollower {
				m.mu.Lock()
				now := m.opt.Now().Unix()
				m.status.LastAttemptAt, m.status.LastSuccessAt, m.status.LastResult, m.status.AppliedVersion = now, now, "unchanged", 5
				m.mu.Unlock()
			}
			h.running(c.running)
			if c.held {
				ml.set("192.0.2.12/24", "192.0.2.10/24")
			} else {
				ml.set("192.0.2.12/24")
			}
			m.vipStatus.Invalidate()
			d := m.BuildDashboard()
			if d.VIP.State != vip.FlowElsewhere || d.VIP.FallbackLevel == "" || d.VIP.Fallback == "" {
				t.Fatalf("no fallback: %+v", d.VIP)
			}
			if d.Verdict.Title == "Could not check just now" {
				t.Fatalf("cannot tell yet: %+v", d.Verdict)
			}
			if d.Verdict.Level != c.level || d.Verdict.Title != c.title {
				t.Fatalf("verdict %+v want %s %s", d.Verdict, c.level, c.title)
			}
			if c.reason != "" && !strings.Contains(d.Verdict.Reason, c.reason) {
				t.Fatalf("reason %q lacks %q", d.Verdict.Reason, c.reason)
			}
			if c.held && d.VIP.Holders != 1 {
				t.Errorf("holders %d", d.VIP.Holders)
			}
		})
	}
}

func TestFallbackKeepalivedUnreadableIsUnknownWithAReason(t *testing.T) {
	m, h, ml := resetMgr(t, RoleStandalone, false, nil)
	h.marker("0123abcd")
	ml.set("192.0.2.11/24")
	os.WriteFile(h.paths().PidFile, []byte("not a number"), 0o644)
	m.vipStatus.Invalidate()
	d := m.BuildDashboard()
	if d.VIP.FallbackLevel != LevelUnknown || !strings.Contains(d.VIP.Fallback, "could not read") || d.VIP.FallbackFix != FixRetry {
		t.Errorf("%+v", d.VIP)
	}
	//the same failed read never shows the old "Cannot tell yet" anywhere, and always offers a way to try again
	if d.Verdict.Title == "Cannot tell yet" || d.VIP.Fallback == "" {
		t.Errorf("verdict %+v", d.Verdict)
	}
	if d.Verdict.Level == LevelUnknown && d.Verdict.FixAction != FixRetry {
		t.Errorf("unknown verdict without a retry: %+v", d.Verdict)
	}
}

func TestVIPScriptLinkParameter(t *testing.T) {
	m, h, ml := resetMgr(t, RoleStandalone, false, nil)
	_ = h
	_ = ml
	m.opt.HubFingerprint = func() string { return strings.Repeat("ab", 32) }
	m.opt.AdminPort = func() string { return ":3000" }
	saveVIP(t, m)
	get := func(q string) map[string]any {
		t.Helper()
		out, w := getJSON(t, m.HandleVIPScript, VIPRouteScript+q)
		if w.Code != 200 || out == nil {
			t.Fatalf("%s: %d %s", q, w.Code, w.Body.String())
		}
		return out
	}
	// without link=1 nothing about linking is in the script
	plain := get("?member=1")
	if l := plain["link"].(map[string]any); l["mode"] != "none" || strings.Contains(plain["script"].(string), "DJ1-") {
		t.Errorf("plain: %v", l)
	}
	// the main server (this host) asks for the main script: it becomes the Primary
	mainSc := get("?member=self&link=1")
	if l := mainSc["link"].(map[string]any); l["mode"] != "primary" {
		t.Errorf("main script: %v", l)
	}
	// the backup script before the main server is the Primary: no code, and a plain reason
	early := get("?member=1&link=1")
	l := early["link"].(map[string]any)
	if l["mode"] != "none" || !strings.Contains(l["reason"].(string), "first") || strings.Contains(early["script"].(string), "DJ1-") {
		t.Errorf("early: %v", l)
	}
	// the main script ran: now the backup script carries the code, the address and the pinned fingerprint, never the secret
	role := RolePrimary
	if err := m.Update(ConfigUpdate{Role: &role, Secret: strPtr(testSecret)}); err != nil {
		t.Fatal(err)
	}
	late := get("?member=1&link=1")
	l = late["link"].(map[string]any)
	sc := late["script"].(string)
	if l["mode"] != "follower" || l["mainUrl"] != "https://192.0.2.11:3000" || l["expiresAt"].(float64) == 0 {
		t.Fatalf("late: %v", l)
	}
	for _, want := range []string{"D_LINK='follower'", "D_LINK_URL='https://192.0.2.11:3000'", "D_LINK_FP='" + strings.Repeat("ab", 32) + "'", "D_LINK_CODE='DJ1-"} {
		if !strings.Contains(sc, want) {
			t.Errorf("script lacks %s", want)
		}
	}
	if strings.Contains(sc, testSecret) || strings.Contains(late["keepalivedConf"].(string), "DJ1-") {
		t.Error("the cluster secret is in the script or the code is in the config")
	}
	if !m.JoinCodeLive() {
		t.Error("no live code after the backup script was made")
	}
	// asking again hands out the same code while it is fresh, so a polling page does not burn codes
	again := get("?member=1&link=1")
	if again["script"] != late["script"] {
		t.Error("a second request made another code")
	}
	// the download carries the same link
	w := httptest.NewRecorder()
	m.HandleVIPScript(w, httptest.NewRequest("GET", VIPRouteScript+"?member=1&link=1&download=1", nil))
	if !strings.Contains(w.Body.String(), "D_LINK='follower'") {
		t.Error("download without the link")
	}
	// no https: no code, and why
	m.opt.HubFingerprint = func() string { return "" }
	m.link.mu.Lock()
	m.link.code = ""
	m.link.mu.Unlock()
	http := get("?member=1&link=1")
	l = http["link"].(map[string]any)
	if l["mode"] != "none" || !strings.Contains(l["reason"].(string), "https") || strings.Contains(http["script"].(string), "DJ1-") {
		t.Errorf("http: %v", l)
	}
}

func TestStatusShowsLinkFactsAndNoSecrets(t *testing.T) {
	r := newLinkRig(t)
	r.makePrimary()
	code, _, _ := r.primary.MintJoinCode()
	r.drop(r.follower, "join", r.joinJSON("aabbccddee30", code, r.fp))
	waitFor(t, "sync", func() bool { return r.follower.Status().AppliedVersion > 0 })
	out, w := getJSON(t, r.follower.HandleStatus, "/api/cluster/status")
	if out["linkedByScript"] != true || out["backup"].(map[string]any)["exists"] != true || len(out["items"].([]any)) == 0 {
		t.Fatalf("%v", out)
	}
	if strings.Contains(w.Body.String(), r.primary.secret()) || strings.Contains(w.Body.String(), "DJ1-") {
		t.Error("secret or code in the status")
	}
	d := r.follower.BuildDashboard()
	if d.Link == nil || d.Link.Primary == "" || len(d.Link.Items) == 0 || !d.Link.ByScript || !d.Link.HasBackup {
		t.Fatalf("link block: %+v", d.Link)
	}
	if !strings.Contains(d.Sync.Mode, "follower") || len(d.Sync.Items) == 0 {
		t.Errorf("sync: %+v", d.Sync)
	}
}

func TestVIPStatusCarriesTheFallbackForTheFloatingIPPage(t *testing.T) {
	m, h, ml := resetMgr(t, RoleStandalone, false, nil)
	ml.set("192.0.2.12/24")
	os.WriteFile(h.paths().MarkerFile, []byte("fingerprint=0123abcd\nmember=192.0.2.12\nvip=192.0.2.10\npeers=192.0.2.11\nlinked=none\n"), 0o644)
	h.running(true)
	m.vipStatus.Invalidate()
	out, _ := getJSON(t, m.HandleVIPStatus, VIPRouteStatus)
	fb, ok := out["fallback"].(map[string]any)
	if !ok || fb["level"] != LevelAttention || fb["word"] != "Servers are not linked" || fb["vip"] != "192.0.2.10" {
		t.Fatalf("%v", out["fallback"])
	}
	// with saved settings there is nothing to fall back to
	saveVIP(t, m)
	out, _ = getJSON(t, m.HandleVIPStatus, VIPRouteStatus)
	if _, has := out["fallback"]; has {
		t.Error("fallback next to saved settings")
	}
}
