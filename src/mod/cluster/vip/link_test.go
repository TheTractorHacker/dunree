package vip

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testLinkDir  = "/dunree/conf/.cluster/autolink"
	testLinkFP   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testLinkCode = "DJ1-0123456789ABCDEFGHJKMNPQRS"
)

func linkOpts(l *Link) ScriptOpts {
	return ScriptOpts{Link: func(role, source, mainAddr string) *Link { return l }}
}

func followerLink() *Link {
	return &Link{Mode: "follower", Dirs: []string{"/nowhere/autolink", testLinkDir}, URL: "https://192.0.2.11:8000", FP: testLinkFP, Code: testLinkCode}
}

func linkScript(t *testing.T, b *sandbox, s Shared, l *Link) string {
	t.Helper()
	so, err := script(&s, nil, envFor("192.0.2.12/24"), -1, nil, b.root, linkOpts(l))
	if err != nil {
		t.Fatal(err)
	}
	return so.Inner
}

// answer plays Dunree: it leaves the result a real Dunree would write for the (fixed) request id of the sandbox.
func answer(b *sandbox, status, msg string) {
	b.write(testLinkDir+"/result.json", `{"v":1,"rid":"aabbccddeeff","action":"x","status":"`+status+`","message":"`+msg+`","at":1}`+"\n")
}

func TestLinkBackupScriptHandsOverTheCode(t *testing.T) {
	b, s := readyBackup(t)
	os.MkdirAll(filepath.Join(b.root, testLinkDir), 0o700)
	answer(b, "ok", "This server follows the main server now.")
	out, code := b.run(linkScript(t, b, s, followerLink()))
	if code != 0 {
		t.Fatalf("code %d\n%s", code, out)
	}
	if !strings.Contains(out, "Linked: This server follows the main server now.") || !strings.Contains(out, "REPLACE its own") {
		t.Errorf("missing text:\n%s", out)
	}
	if strings.Contains(out, testLinkCode) {
		t.Errorf("the join code was printed:\n%s", out)
	}
	if !strings.Contains(b.read("etc/keepalived/dunree-installed"), "linked=follower\n") {
		t.Errorf("marker: %s", b.read("etc/keepalived/dunree-installed"))
	}
	// the request waits in the private folder with mode 0600; a real Dunree deletes it
	p := filepath.Join(b.root, testLinkDir, "join.request")
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	got := b.read(testLinkDir + "/join.request")
	for _, want := range []string{`"action":"join"`, `"rid":"aabbccddeeff"`, `"url":"https://192.0.2.11:8000"`, `"fp":"` + testLinkFP + `"`, `"code":"` + testLinkCode + `"`} {
		if !strings.Contains(got, want) {
			t.Errorf("request lacks %s: %s", want, got)
		}
	}
	// no cluster secret anywhere in the script
	if strings.Contains(linkScript(t, b, s, followerLink()), "secret") && strings.Contains(linkScript(t, b, s, followerLink()), "D_LINK_SECRET") {
		t.Error("a secret variable exists")
	}
}

func TestLinkMainScriptAsksForPrimary(t *testing.T) {
	b, s := readyBackup(t)
	os.MkdirAll(filepath.Join(b.root, testLinkDir), 0o700)
	answer(b, "ok", "This server is the main server now.")
	out, code := b.run(linkScript(t, b, s, &Link{Mode: "primary", Dirs: []string{testLinkDir}}))
	if code != 0 || !strings.Contains(out, "Linked: This server is the main server now.") {
		t.Fatalf("code %d\n%s", code, out)
	}
	if got := b.read(testLinkDir + "/primary.request"); !strings.Contains(got, `"action":"primary"`) || strings.Contains(got, "code") {
		t.Errorf("request: %s", got)
	}
	if !strings.Contains(b.read("etc/keepalived/dunree-installed"), "linked=primary\n") {
		t.Error("marker")
	}
	if strings.Contains(out, "REPLACE") {
		t.Error("the main server script warns about replacing")
	}
}

func TestLinkProblemsAreNotesAndKeepTheFloatingIP(t *testing.T) {
	cases := []struct {
		name  string
		setup func(b *sandbox)
		want  string
	}{
		{"folder missing", func(b *sandbox) {}, "Dunree's folder was not found"},
		{"dunree silent", func(b *sandbox) { os.MkdirAll(filepath.Join(b.root, testLinkDir), 0o700) }, "did not answer the link request"},
		{"dunree refuses", func(b *sandbox) {
			os.MkdirAll(filepath.Join(b.root, testLinkDir), 0o700)
			answer(b, "error", "The main server did not accept the code.")
		}, "not linked. The main server did not accept the code."},
		{"folder open to others", func(b *sandbox) {
			os.MkdirAll(filepath.Join(b.root, testLinkDir), 0o755)
			os.Chmod(filepath.Join(b.root, testLinkDir), 0o755)
		}, "not private enough"},
		{"folder is a link", func(b *sandbox) {
			os.MkdirAll(filepath.Join(b.root, "elsewhere"), 0o700)
			os.MkdirAll(filepath.Dir(filepath.Join(b.root, testLinkDir)), 0o755)
			os.Symlink(filepath.Join(b.root, "elsewhere"), filepath.Join(b.root, testLinkDir))
		}, "not private enough"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, s := readyBackup(t)
			c.setup(b)
			out, code := b.run(linkScript(t, b, s, followerLink()))
			if code != 0 || !strings.Contains(out, c.want) || !strings.Contains(out, "OK: keepalived is running") {
				t.Fatalf("code %d\n%s", code, out)
			}
			if !strings.Contains(b.read("etc/keepalived/dunree-installed"), "linked=none\n") {
				t.Errorf("marker: %s", b.read("etc/keepalived/dunree-installed"))
			}
		})
	}
}

func TestLinkIgnoresAnOldAnswer(t *testing.T) {
	b, s := readyBackup(t)
	b.write(testLinkDir+"/result.json", `{"v":1,"rid":"000000000000","action":"join","status":"ok","message":"old","at":1}`+"\n")
	out, _ := b.run(linkScript(t, b, s, followerLink()))
	if strings.Contains(out, "Linked: old") {
		t.Errorf("an answer to another request counted:\n%s", out)
	}
}

func TestLinkWithoutLinkWritesNothing(t *testing.T) {
	b, s := readyBackup(t)
	os.MkdirAll(filepath.Join(b.root, testLinkDir), 0o700)
	out, code := b.run(b.script(s, "192.0.2.12/24", -1))
	if code != 0 {
		t.Fatal(out)
	}
	if _, err := os.Stat(filepath.Join(b.root, testLinkDir, "join.request")); err == nil {
		t.Error("a request was written")
	}
	if !strings.Contains(b.read("etc/keepalived/dunree-installed"), "linked=none\n") {
		t.Error("marker")
	}
}

func TestLinkRefusesHostileValues(t *testing.T) {
	_, s := readyBackup(t)
	bad := []*Link{
		{Mode: "follower", Dirs: []string{testLinkDir}, URL: "https://x';id;'", FP: testLinkFP, Code: testLinkCode},
		{Mode: "follower", Dirs: []string{testLinkDir}, URL: "http://192.0.2.11:8000", FP: testLinkFP, Code: testLinkCode},
		{Mode: "follower", Dirs: []string{testLinkDir}, URL: "https://192.0.2.11:8000", FP: testLinkFP, Code: "DJ1-$(id)"},
		{Mode: "follower", Dirs: []string{testLinkDir}, URL: "https://192.0.2.11:8000", FP: "abc", Code: testLinkCode},
		{Mode: "follower", Dirs: []string{"/a b/../$x"}, URL: "https://192.0.2.11:8000", FP: testLinkFP, Code: testLinkCode},
		{Mode: "root", Dirs: []string{testLinkDir}},
		{Mode: "follower", Dirs: []string{testLinkDir}, URL: "https://192.0.2.11:8000", FP: testLinkFP, Code: testLinkCode + "\n"},
	}
	for i, l := range bad {
		if _, err := ScriptWith(&s, nil, envFor("192.0.2.12/24"), -1, nil, linkOpts(l)); err == nil {
			t.Errorf("case %d accepted: %+v", i, l)
		}
	}
	if _, err := ScriptWith(&s, nil, envFor("192.0.2.12/24"), -1, nil, linkOpts(followerLink())); err != nil {
		t.Fatalf("the good link was refused: %v", err)
	}
}

func TestLinkTurnOffUnlinksAFollower(t *testing.T) {
	b, s := installed(t, false)
	_ = s
	os.MkdirAll(filepath.Join(b.root, testLinkDir), 0o700)
	b.write("etc/keepalived/dunree-installed", "fingerprint=0123abcd\nmember=192.0.2.12\nvip=192.0.2.10\nlinked=follower\n")
	answer(b, "ok", "This server runs on its own again.")
	in := offIn()
	in.LinkDirs = []string{testLinkDir}
	out, code := b.run(offScript(t, b, ScriptKindOff, in))
	if code != 0 || !strings.Contains(out, "This server runs on its own again.") {
		t.Fatalf("code %d\n%s", code, out)
	}
	if got := b.read(testLinkDir + "/leave.request"); !strings.Contains(got, `"action":"leave"`) {
		t.Errorf("leave request: %q", got)
	}
	if !strings.Contains(b.read("etc/keepalived/dunree-installed"), "linked=none") {
		t.Errorf("marker: %s", b.read("etc/keepalived/dunree-installed"))
	}
}

func TestLinkTurnOffKeepsThePrimaryUnlessRemoved(t *testing.T) {
	for _, kind := range []string{ScriptKindOff, ScriptKindRemove} {
		b, _ := installed(t, false)
		os.MkdirAll(filepath.Join(b.root, testLinkDir), 0o700)
		b.write("etc/keepalived/dunree-installed", "fingerprint=0123abcd\nmember=192.0.2.12\nvip=192.0.2.10\nlinked=primary\n")
		answer(b, "ok", "This server runs on its own again.")
		in := offIn()
		in.LinkDirs = []string{testLinkDir}
		out, code := b.run(offScript(t, b, kind, in))
		if code != 0 {
			t.Fatalf("%s: code %d\n%s", kind, code, out)
		}
		_, err := os.Stat(filepath.Join(b.root, testLinkDir, "leave.request"))
		if (kind == ScriptKindRemove) != (err == nil) {
			t.Errorf("%s: leave request present=%v", kind, err == nil)
		}
	}
}
