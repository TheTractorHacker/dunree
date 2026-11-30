package cluster

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	if err := addWebUICA(primary, p, true); err != nil {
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
	addWebUICA(primary, p, true)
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
	addWebUICA(primary, p2, true)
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
	if err := addWebUICA(dir, p, true); err != nil || len(p.Roots) != n {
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

// A follower that does not say it understands the CA (an older version, or -webui_tls off) never gets the CA key.
func TestWebUICANotSentToFollowerWithoutSupport(t *testing.T) {
	p := newPair(t, false)
	for _, d := range []string{p.pDir, p.fDir} {
		os.RemoveAll(filepath.Join(d, "webui"))
		if _, err := webuitls.EnsureCert(filepath.Join(d, "webui"), webuitls.ModeAuto); err != nil {
			t.Fatal(err)
		}
	}
	fBefore, _ := os.ReadFile(filepath.Join(p.fDir, "webui-ca", "ca.crt"))
	p.follower.opt.WebUITLSAuto = nil
	if err := p.sync(t); err != nil {
		t.Fatal(err)
	}
	fAfter, _ := os.ReadFile(filepath.Join(p.fDir, "webui-ca", "ca.crt"))
	if string(fAfter) != string(fBefore) {
		t.Fatal("a follower without support must keep its own CA and never receive the key")
	}
	raw, _, payload, err := p.primary.primary.currentFor(false, false)
	if err != nil || strings.Contains(string(raw), "ca.key") {
		t.Fatal("the plain snapshot is built without the CA")
	}
	for _, r := range payload.Roots {
		if r == "webui-ca" {
			t.Fatal("the root must not be declared for such a follower")
		}
	}
}

// The primary switches to keep-own: a follower that got the shared CA drops it, one that never had it keeps its own.
func TestWebUICAKeepOwnDropsSharedCA(t *testing.T) {
	p := newPair(t, false)
	for _, d := range []string{p.pDir, p.fDir} {
		os.RemoveAll(filepath.Join(d, "webui"))
		if _, err := webuitls.EnsureCert(filepath.Join(d, "webui"), webuitls.ModeAuto); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.sync(t); err != nil {
		t.Fatal(err)
	}
	pCrt, _ := os.ReadFile(filepath.Join(p.pDir, "webui-ca", "ca.crt"))
	if got, _ := os.ReadFile(filepath.Join(p.fDir, "webui-ca", "ca.crt")); string(got) != string(pCrt) {
		t.Fatal("shared CA not taken")
	}
	own := true
	if err := p.primary.Update(ConfigUpdate{OwnWebUICA: &own}); err != nil {
		t.Fatal(err)
	}
	if err := p.sync(t); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(p.fDir, "webui-ca", "ca.key")); err == nil {
		t.Fatal("the shared CA key must be removed from the follower when sharing is turned off")
	}
}

// A primary that sends a world readable key still gets 0600 / 0700 on the follower.
func TestWebUICAFollowerPermissions(t *testing.T) {
	primary := t.TempDir()
	webuitls.EnsureCert(filepath.Join(primary, "webui"), webuitls.ModeAuto)
	p, _ := CollectFiles(primary, true)
	addWebUICA(primary, p, true)
	for i := range p.Files {
		if strings.HasPrefix(p.Files[i].Path, "webui-ca/") {
			p.Files[i].Mode = 0o666
		}
	}
	follower := t.TempDir()
	if _, err := (&Applier{ConfDir: follower}).ApplyPayload(p, "t1"); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(follower, "webui-ca")); st.Mode().Perm() != 0o700 {
		t.Fatalf("folder %v", st.Mode())
	}
	if st, _ := os.Stat(filepath.Join(follower, "webui-ca", "ca.key")); st.Mode().Perm() != 0o600 {
		t.Fatalf("key %v", st.Mode())
	}
}

// A CA that is not name constrained is never installed from a snapshot.
func TestWebUICAWideCARejectedInSnapshot(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "evil"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	kd, _ := x509.MarshalECPrivateKey(priv)
	p := &Payload{Roots: []string{"webui-ca"}, Files: []FileEntry{
		{Path: "webui-ca/ca.crt", Data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})},
		{Path: "webui-ca/ca.key", Data: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})}}}
	p.ContentHash = HashFiles(p.Files)
	if err := ValidatePayload(p); err == nil {
		t.Fatal("an unconstrained CA must be rejected")
	}
}

// Upgrade: a follower pinned to the old self-signed leaf cannot match the new leaf. It must say what to do, and a
// follower pinned to the CA keeps working.
func TestPinnedToOldLeafAfterUpgrade(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "webui")
	old, _ := webuitls.EnsureCert(dir, webuitls.ModeAuto)
	oldPin := strings.ToLower(strings.ReplaceAll(old.Fingerprint, ":", ""))
	os.Remove(filepath.Join(dir, "webui.crt")) // the new version re-signs the leaf
	ci, err := webuitls.EnsureCert(dir, webuitls.ModeAuto)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = webuitls.ServerTLSConfig(ci)
	srv.StartTLS()
	defer srv.Close()
	_, err = newPinnedClient(oldPin).Get(srv.URL)
	if err == nil || !strings.Contains(err.Error(), "link it again") {
		t.Fatalf("expected a plain instruction, got %v", err)
	}
	if _, err := newPinnedClient(strings.ToLower(strings.ReplaceAll(ci.CA.Fingerprint(), ":", ""))).Get(srv.URL); err != nil {
		t.Fatal(err)
	}
}
