package cluster

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/sessions"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy/captcha"
	"github.com/TheTractorHacker/dunree/mod/dynamicproxy/loadbalance"
)

const testSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestKeyMaterialUnsetNeverReturnsTheUUID(t *testing.T) {
	for _, purpose := range []string{PurposeCaptchaSession, PurposeStickySession} {
		if got := KeyMaterial("", "node-uuid-1", purpose); got != "" {
			t.Fatalf("without a cluster secret there is no shared key, got %q", got)
		}
	}
	var m *Manager
	if got := m.KeyMaterial("abc", PurposeCaptchaSession); got == "abc" || len(got) != 64 {
		t.Fatalf("nil manager must not pass the uuid through, got %q", got)
	}
}

func TestKeyMaterialSharedAcrossNodesAndSeparatedByPurpose(t *testing.T) {
	a := KeyMaterial(testSecret, "uuid-A", PurposeCaptchaSession)
	b := KeyMaterial(testSecret, "uuid-B", PurposeCaptchaSession)
	if a != b {
		t.Fatal("nodes with the same secret must derive the same key regardless of UUID")
	}
	if a == KeyMaterial(testSecret, "uuid-A", PurposeStickySession) {
		t.Fatal("different purposes must derive different keys")
	}
	if a == KeyMaterial(testSecret+"x", "uuid-A", PurposeCaptchaSession) {
		t.Fatal("different secrets must derive different keys")
	}
	if strings.Contains(a, testSecret) || strings.Contains(a, "uuid-A") {
		t.Fatal("derived key must not contain its inputs")
	}
	if string(DeriveKey(testSecret, PurposeSyncSign, 32)) == string(DeriveKey(testSecret, PurposeSyncEncrypt, 32)) {
		t.Fatal("signing and encryption keys must differ")
	}
}

func TestCaptchaSessionAcceptedAcrossNodes(t *testing.T) {
	nodeA := captcha.NewSessionStoreWithSecret(KeyMaterial(testSecret, "uuid-A", PurposeCaptchaSession))
	nodeB := captcha.NewSessionStoreWithSecret(KeyMaterial(testSecret, "uuid-B", PurposeCaptchaSession))
	tok, _ := nodeA.Issue("app.example.com", 600)
	if ok, reason := nodeB.Validate("app.example.com", tok); !ok {
		t.Fatalf("node B rejected node A's CAPTCHA session: %s", reason)
	}
	other := captcha.NewSessionStoreWithSecret(KeyMaterial(testSecret+"different", "uuid-B", PurposeCaptchaSession))
	if ok, _ := other.Validate("app.example.com", tok); ok {
		t.Fatal("a node with another secret accepted the session")
	}
	// A cluster session is not valid for a node without the secret
	legacy := captcha.NewSessionStoreWithSecret("uuid-B")
	if ok, _ := legacy.Validate("app.example.com", tok); ok {
		t.Fatal("a standalone node accepted a cluster session")
	}
}

// Without a cluster secret each node signs with its own install secret: stable across restarts of the same
// conf folder, not shared with another node, and not the node UUID.
func TestCaptchaUnsetUsesInstallSecret(t *testing.T) {
	dirA, dirB := t.TempDir(), t.TempDir()
	a1, err := NewManager(Options{ConfDir: dirA, NodeID: "uuid-A"})
	if err != nil {
		t.Fatal(err)
	}
	a2, _ := NewManager(Options{ConfDir: dirA, NodeID: "uuid-A"}) //restart of the same install
	b, _ := NewManager(Options{ConfDir: dirB, NodeID: "uuid-A"})  //another install, even with the same uuid
	storeFor := func(m *Manager) *captcha.SessionStore {
		return captcha.NewSessionStoreWithSecret(m.KeyMaterial("uuid-A", PurposeCaptchaSession))
	}
	tok, _ := storeFor(a1).Issue("h.example.com", 600)
	if ok, _ := storeFor(a2).Validate("h.example.com", tok); !ok {
		t.Fatal("a restart must keep accepting the CAPTCHA passes it issued")
	}
	if ok, _ := storeFor(b).Validate("h.example.com", tok); ok {
		t.Fatal("per node isolation must stay without a cluster secret")
	}
	//a token forged with a key derived from the (public) uuid must not be accepted
	forged, _ := captcha.NewSessionStoreWithSecret("uuid-A").Issue("h.example.com", 600)
	if ok, _ := storeFor(a1).Validate("h.example.com", forged); ok {
		t.Fatal("a cookie signed with a key derived from the node UUID was accepted")
	}
}

func newLB(key string) *loadbalance.RouteManager {
	m := &loadbalance.RouteManager{Options: loadbalance.Options{SystemUUID: key}}
	m.ResetSessions()
	return m
}

func TestStickyCookieAcceptedAcrossNodes(t *testing.T) {
	a := newLB(KeyMaterial(testSecret, "uuid-A", PurposeStickySession))
	b := newLB(KeyMaterial(testSecret, "uuid-B", PurposeStickySession))

	req := httptest.NewRequest("GET", "http://x/", nil)
	rec := httptest.NewRecorder()
	sess, _ := a.SessionStore.Get(req, loadbalance.STICKY_SESSION_NAME)
	sess.Values["zr_sid_origin"] = "10.0.0.5:80"
	if err := sess.Save(req, rec); err != nil {
		t.Fatal(err)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("no cookie issued")
	}

	req2 := httptest.NewRequest("GET", "http://x/", nil)
	req2.AddCookie(cookies[0])
	got, err := b.SessionStore.Get(req2, loadbalance.STICKY_SESSION_NAME)
	if err != nil || got.Values["zr_sid_origin"] != "10.0.0.5:80" {
		t.Fatalf("node B did not accept node A's sticky cookie: %v %v", err, got.Values)
	}

	// Different purpose key (captcha) must not decode the sticky cookie
	wrong := sessions.NewCookieStore([]byte(KeyMaterial(testSecret, "uuid-A", PurposeCaptchaSession)))
	req2b := httptest.NewRequest("GET", "http://x/", nil)
	req2b.AddCookie(cookies[0])
	if g, _ := wrong.Get(req2b, loadbalance.STICKY_SESSION_NAME); g.Values["zr_sid_origin"] != nil {
		t.Fatal("sticky cookie decoded with the captcha purpose key")
	}

	// Unset: per node keys (each install has its own secret), cookies not shared
	ma, _ := NewManager(Options{ConfDir: t.TempDir(), NodeID: "uuid-A"})
	mb, _ := NewManager(Options{ConfDir: t.TempDir(), NodeID: "uuid-B"})
	c := newLB(ma.KeyMaterial("uuid-A", PurposeStickySession))
	d := newLB(mb.KeyMaterial("uuid-B", PurposeStickySession))
	rec2 := httptest.NewRecorder()
	reqC := httptest.NewRequest("GET", "http://x/", nil)
	s2, _ := c.SessionStore.Get(reqC, loadbalance.STICKY_SESSION_NAME)
	s2.Values["zr_sid_origin"] = "10.0.0.5:80"
	s2.Save(reqC, rec2)
	req3 := httptest.NewRequest("GET", "http://x/", nil)
	req3.AddCookie(rec2.Result().Cookies()[0])
	if g, _ := d.SessionStore.Get(req3, loadbalance.STICKY_SESSION_NAME); g.Values["zr_sid_origin"] != nil {
		t.Fatal("standalone nodes must not share sticky cookies")
	}
	_ = http.StatusOK
}

func TestValidateSecret(t *testing.T) {
	if ValidateSecret("short") == nil {
		t.Fatal("short secret accepted")
	}
	s, err := GenerateSecret()
	if err != nil || len(s) != 64 || ValidateSecret(s) != nil {
		t.Fatalf("generated secret invalid: %q %v", s, err)
	}
	s2, _ := GenerateSecret()
	if s == s2 {
		t.Fatal("generated secrets repeat")
	}
}
