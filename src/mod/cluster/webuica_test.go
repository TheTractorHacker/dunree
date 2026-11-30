package cluster

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/webuitls"
)

// The admin page's local CA travels in the snapshot so one trust covers both servers.
func TestWebUICASharedInSnapshot(t *testing.T) {
	primary := t.TempDir()
	if _, err := webuitls.EnsureCert(filepath.Join(primary, "webui"), webuitls.ModeAuto); err != nil {
		t.Fatal(err)
	}
	wantCrt, _ := os.ReadFile(filepath.Join(primary, "webui-ca", "ca.crt"))

	p, err := CollectFiles(primary, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := addWebUICA(primary, p); err != nil {
		t.Fatal(err)
	}
	if err := ValidatePayload(p); err != nil {
		t.Fatalf("a snapshot with the CA must validate: %v", err)
	}
	for _, f := range p.Files {
		if f.Path == "webui/webui.key" || f.Path == "webui/webui.crt" {
			t.Fatalf("the server certificate key of the primary must never travel: %s", f.Path)
		}
	}
	// a follower applies it: it now has the primary's CA, and its own server certificate is renewed from it at the restart
	follower := t.TempDir()
	if _, err := webuitls.EnsureCert(filepath.Join(follower, "webui"), webuitls.ModeAuto); err != nil {
		t.Fatal(err)
	}
	if _, err := (&Applier{ConfDir: follower}).ApplyPayload(p, "t1"); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(follower, "webui-ca", "ca.crt"))
	if string(got) != string(wantCrt) {
		t.Fatal("the follower did not take over the CA")
	}
	if st, _ := os.Stat(filepath.Join(follower, "webui-ca", "ca.key")); st == nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("ca.key must be 0600 on the follower: %v", st)
	}
	info, err := webuitls.EnsureCert(filepath.Join(follower, "webui"), webuitls.ModeAuto)
	if err != nil || !info.Generated || info.CACreated {
		t.Fatalf("the follower's old server certificate must be re-signed by the shared CA (err=%v)", err)
	}
	if err := info.CA.VerifyLeaf(info.Certificate.Leaf, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
}

func TestWebUICAPayloadRejectsBadPairs(t *testing.T) {
	primary := t.TempDir()
	webuitls.EnsureCert(filepath.Join(primary, "webui"), webuitls.ModeAuto)
	other := t.TempDir()
	webuitls.EnsureCert(filepath.Join(other, "webui"), webuitls.ModeAuto)

	p, _ := CollectFiles(primary, true)
	addWebUICA(primary, p)
	otherKey, _ := os.ReadFile(filepath.Join(other, "webui-ca", "ca.key"))
	for i := range p.Files {
		if p.Files[i].Path == "webui-ca/ca.key" {
			p.Files[i].Data = otherKey //a key of another CA
		}
	}
	p.ContentHash = HashFiles(p.Files)
	if err := ValidatePayload(p); err == nil {
		t.Fatal("a CA key that does not belong to the certificate must be rejected")
	}
	// extra file names in the CA root are not allowed
	p2, _ := CollectFiles(primary, true)
	addWebUICA(primary, p2)
	p2.Files = append(p2.Files, FileEntry{Path: "webui-ca/evil.sh", Data: []byte("x")})
	p2.ContentHash = HashFiles(p2.Files)
	if err := ValidatePayload(p2); err == nil {
		t.Fatal("unknown file in the CA root accepted")
	}
}

func TestWebUICANothingToShare(t *testing.T) {
	dir := t.TempDir() // custom certificate or plain HTTP: no CA folder
	p, _ := CollectFiles(dir, true)
	n := len(p.Roots)
	if err := addWebUICA(dir, p); err != nil || len(p.Roots) != n {
		t.Fatal("no CA: the snapshot must not change")
	}
}

// End to end over the real sync: the follower ends up with the primary's CA; with "keep its own" on it does not.
func TestWebUICAEndToEnd(t *testing.T) {
	for _, own := range []bool{false, true} {
		p := newPair(t, false)
		for _, d := range []string{p.pDir, p.fDir} {
			os.RemoveAll(filepath.Join(d, "webui")) //the shared fixture holds a fake pair
			if _, err := webuitls.EnsureCert(filepath.Join(d, "webui"), webuitls.ModeAuto); err != nil {
				t.Fatal(err)
			}
		}
		pCrt, _ := os.ReadFile(filepath.Join(p.pDir, "webui-ca", "ca.crt"))
		fBefore, _ := os.ReadFile(filepath.Join(p.fDir, "webui-ca", "ca.crt"))
		if string(pCrt) == string(fBefore) {
			t.Fatal("the two servers must start with different CAs")
		}
		if own {
			if err := p.primary.Update(ConfigUpdate{OwnWebUICA: &own}); err != nil {
				t.Fatal(err)
			}
		}
		if err := p.sync(t); err != nil {
			t.Fatal(err)
		}
		fAfter, _ := os.ReadFile(filepath.Join(p.fDir, "webui-ca", "ca.crt"))
		if own && string(fAfter) != string(fBefore) {
			t.Fatal("keep-own is on: the follower must keep its own CA")
		}
		if !own && string(fAfter) != string(pCrt) {
			t.Fatal("the follower did not take the primary's CA")
		}
		if _, err := os.Stat(filepath.Join(p.fDir, "webui", "webui.key")); err != nil {
			t.Fatal("the follower's own server key must stay")
		}
	}
}

// A pin can be the CA's fingerprint: it survives a renewal of the server certificate, and a forged chain does not pass.
func TestPinnedClientAcceptsCAPin(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "webui")
	ci, err := webuitls.EnsureCert(dir, webuitls.ModeAuto)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	srv.TLS = webuitls.ServerTLSConfig(ci)
	srv.StartTLS()
	defer srv.Close()
	hexOf := func(fp string) string { return strings.ToLower(strings.ReplaceAll(fp, ":", "")) }
	get := func(pin string) error {
		resp, err := newPinnedClient(pin).Get(srv.URL)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get(hexOf(ci.Fingerprint)); err != nil {
		t.Fatalf("leaf pin: %v", err)
	}
	if err := get(hexOf(ci.CA.Fingerprint())); err != nil {
		t.Fatalf("CA pin: %v", err)
	}
	if err := get(strings.Repeat("ab", 32)); err == nil {
		t.Fatal("a wrong pin was accepted")
	}
	// another server's CA pin must not pass for this server
	other, _ := webuitls.EnsureCert(filepath.Join(t.TempDir(), "webui"), webuitls.ModeAuto)
	if err := get(hexOf(other.CA.Fingerprint())); err == nil {
		t.Fatal("the pin of another CA was accepted")
	}
}
