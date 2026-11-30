package vip

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func offIn() OffInput {
	return OffInput{Label: "node-b", Addr: "192.0.2.12", VIP: "192.0.2.10", Iface: "ens18"}
}

func offScript(t *testing.T, b *sandbox, kind string, in OffInput) string {
	t.Helper()
	o, err := scriptOff(kind, in, b.root)
	if err != nil {
		t.Fatal(err)
	}
	return o.Inner
}

// useOffStubs replaces systemctl so stop removes the floating IP and the
// "active" flag, like keepalived does, and is-enabled follows the enabled flag.
func useOffStubs(b *sandbox) {
	sh := filepath.Join(b.tool, "sh")
	body := "#!" + sh + "\n" + `echo "${0##*/} $*" >> "$ST/calls.log"
case "$1" in
is-active) [ -f "$ST/active" ];;
is-enabled) [ -f "$ST/enabled" ];;
stop) if [ -f "$ST/stop-fail" ]; then exit 1; fi; rm -f "$ST/active"; if [ ! -f "$ST/vip-stays" ]; then grep -v secondary "$ST/ip-addr.txt" > "$ST/ip.tmp"; cat "$ST/ip.tmp" > "$ST/ip-addr.txt"; fi;;
disable) rm -f "$ST/enabled";;
restart|start) : > "$ST/active"; : > "$ST/enabled"; if [ -f "$ST/will-hold" ]; then cat "$ST/vip-line" >> "$ST/ip-addr.txt"; fi;;
*) :;;
esac
`
	os.WriteFile(filepath.Join(b.bin, "systemctl"), []byte(body), 0o755)
}

// installed runs the real installer in the sandbox, so the remove script is
// tested against exactly what the installer writes.
func installed(t *testing.T, ufw bool) (*sandbox, Shared) {
	t.Helper()
	b, s := readyBackup(t)
	useOffStubs(b)
	b.set("will-hold", true)
	if ufw {
		b.set("ufw-active", true)
		b.write("etc/ufw/before.rules", rulesFile)
	}
	env := envFor("192.0.2.12/24")
	env.Listener.BoundAddr = "192.0.2.10"
	so, err := script(&s, nil, env, -1, nil, b.root, ScriptOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if out, code := b.run(so.Inner); code != 0 {
		t.Fatalf("install: %d\n%s", code, out)
	}
	if !hasFile(b, "etc/keepalived/dunree-installed") || !hasFile(b, "etc/sysctl.d/60-dunree-vip.conf") {
		t.Fatal("installer wrote no marker or sysctl file")
	}
	return b, s
}

func TestScriptOffSyntaxAndEnvelope(t *testing.T) {
	var shells []string
	for _, n := range []string{"sh", "dash", "bash"} {
		if p, err := exec.LookPath(n); err == nil {
			shells = append(shells, p)
		}
	}
	bb, _ := exec.LookPath("busybox")
	shellcheck, _ := exec.LookPath("shellcheck")
	for _, kind := range []string{ScriptKindOff, ScriptKindRemove} {
		o, err := ScriptOff(kind, offIn())
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		for name, text := range map[string]string{"wrapped.sh": o.Script, "inner.sh": o.Inner} {
			f := filepath.Join(dir, name)
			os.WriteFile(f, []byte(text), 0o600)
			for _, sh := range shells {
				if b, err := exec.Command(sh, "-n", f).CombinedOutput(); err != nil {
					t.Errorf("%s %s %s: %v %s", kind, name, sh, err, b)
				}
			}
			if bb != "" {
				if b, err := exec.Command(bb, "sh", "-n", f).CombinedOutput(); err != nil {
					t.Errorf("%s %s busybox: %v %s", kind, name, err, b)
				}
			}
			if shellcheck != "" && name == "inner.sh" {
				if b, err := exec.Command(shellcheck, "-s", "sh", f).CombinedOutput(); err != nil {
					t.Errorf("%s shellcheck: %s", kind, b)
				}
			}
		}
		if !strings.HasPrefix(o.Script, "# Dunree: ") || !strings.Contains(o.Script, "dunree_main </dev/null") {
			t.Errorf("%s: envelope", kind)
		}
		if strings.Contains(o.Inner, "apt-get") || strings.Contains(o.Inner, "dnf ") || strings.Contains(o.Inner, "remove keepalived") {
			t.Errorf("%s: touches packages", kind)
		}
	}
}

func TestScriptOffRefusesHostileValues(t *testing.T) {
	bad := []string{"a'b", "a$(id)", "a`id`", "a\nb", "a;b", "a\"b", "a\\b", "", strings.Repeat("a", 40)}
	for _, v := range bad {
		in := offIn()
		in.Label = v
		if _, err := ScriptOff(ScriptKindOff, in); err == nil {
			t.Errorf("label %q accepted", v)
		}
		in = offIn()
		in.Iface = "e'" + v
		if _, err := ScriptOff(ScriptKindOff, in); err == nil {
			t.Errorf("iface %q accepted", v)
		}
	}
	for _, v := range []string{"192.0.2.12'; id", "not-an-ip", "192.0.2.12\n1"} {
		in := offIn()
		in.Addr = v
		if _, err := ScriptOff(ScriptKindOff, in); err == nil {
			t.Errorf("addr %q accepted", v)
		}
		in = offIn()
		in.VIP = v
		if _, err := ScriptOff(ScriptKindOff, in); err == nil {
			t.Errorf("vip %q accepted", v)
		}
	}
	if _, err := ScriptOff("install", offIn()); err == nil {
		t.Error("unknown kind accepted")
	}
	// every $D_ value is used inside double quotes
	for n, line := range strings.Split(scriptOffBody, "\n") {
		if strings.Contains(line, "$D_") && strings.Count(line, `"`)%2 == 1 {
			t.Errorf("line %d has an odd number of quotes: %s", n+1, line)
		}
	}
}

func TestScriptOffGolden(t *testing.T) {
	for _, kind := range []string{ScriptKindOff, ScriptKindRemove} {
		o, err := ScriptOff(kind, offIn())
		if err != nil {
			t.Fatal(err)
		}
		scriptGolden(t, "script-"+kind+".sh.txt", o.Script)
	}
}

func TestSandboxOffStopsAndIsIdempotent(t *testing.T) {
	b, _ := installed(t, true)
	text := offScript(t, b, ScriptKindOff, offIn())
	out, code := b.run(text)
	if code != 0 || !strings.Contains(out, "keepalived is stopped on node-b and will not start at boot") {
		t.Fatalf("%d\n%s", code, out)
	}
	if !strings.Contains(b.calls(), "systemctl stop keepalived") || !strings.Contains(b.calls(), "systemctl disable keepalived") {
		t.Errorf("calls:\n%s", b.calls())
	}
	// off leaves every file
	for _, f := range []string{"etc/keepalived/keepalived.conf", "etc/keepalived/dunree-installed", "etc/sysctl.d/60-dunree-vip.conf"} {
		if !hasFile(b, f) {
			t.Errorf("off removed %s", f)
		}
	}
	if !strings.Contains(b.read("etc/ufw/before.rules"), "# BEGIN dunree-vip") {
		t.Error("off touched the ufw rules")
	}
	out, code = b.run(text)
	if code != 0 || !strings.Contains(out, "already turned off") {
		t.Fatalf("second run: %d\n%s", code, out)
	}
	if !strings.Contains(out, "Go back to the Dunree page. It shows this server's progress by itself.") {
		t.Error("final line missing")
	}
}

func TestSandboxOffFailures(t *testing.T) {
	b, _ := installed(t, false)
	text := offScript(t, b, ScriptKindOff, offIn())
	b.set("stop-fail", true)
	out, code := b.run(text)
	if code == 0 || !strings.Contains(out, "PROBLEM: keepalived did not stop") || !strings.Contains(out, "What to do:") {
		t.Fatalf("%d\n%s", code, out)
	}
	b.set("stop-fail", false)
	b.set("vip-stays", true)
	out, code = b.run(text)
	if code == 0 || !strings.Contains(out, "still on this server") {
		t.Fatalf("%d\n%s", code, out)
	}
	// the wrong server
	b.host("ens18", "192.0.2.99", false, "192.0.2.10")
	out, code = b.run(text)
	if code == 0 || !strings.Contains(out, "This is not node-b") {
		t.Fatalf("%d\n%s", code, out)
	}
	// not root
	os.WriteFile(filepath.Join(b.st, "uid"), []byte("1000\n"), 0o644)
	out, code = b.run(text)
	if code == 0 || !strings.Contains(out, "must run as root") {
		t.Fatalf("%d\n%s", code, out)
	}
}

func TestSandboxRemoveEverythingTheInstallerWrote(t *testing.T) {
	b, _ := installed(t, true)
	// the user's own lines must survive byte for byte
	rules := b.read("etc/ufw/before.rules")
	if strings.Count(rules, "# BEGIN dunree-vip") != 1 {
		t.Fatal("installer wrote no ufw block")
	}
	b.set("fwd", true)
	b.set("fwd-has", true)
	text := offScript(t, b, ScriptKindRemove, offIn())
	out, code := b.run(text)
	if code != 0 {
		t.Fatalf("%d\n%s", code, out)
	}
	for _, f := range []string{"etc/keepalived/keepalived.conf", "etc/keepalived/dunree-installed", "etc/sysctl.d/60-dunree-vip.conf"} {
		if hasFile(b, f) {
			t.Errorf("%s was not removed", f)
		}
	}
	if got := b.read("etc/ufw/before.rules"); got != rulesFile {
		t.Errorf("rules not restored byte for byte:\n%q\nwant\n%q", got, rulesFile)
	}
	backups := 0
	for _, f := range b.files() {
		if strings.Contains(f, "before.rules.dunree-backup-") {
			backups++
		}
	}
	if backups < 1 {
		t.Error("no ufw backup kept")
	}
	c := b.calls()
	for _, want := range []string{"systemctl stop keepalived", "systemctl disable keepalived", "ufw reload", "sysctl --system", "--remove-rich-rule=rule protocol value=\"vrrp\" accept", "firewall-cmd --reload"} {
		if !strings.Contains(c, want) {
			t.Errorf("missing call %q in\n%s", want, c)
		}
	}
	if strings.Contains(c, "apt-get") || strings.Contains(c, "dnf") {
		t.Error("package manager used")
	}
	// the installer keeps no other file behind except backups: nothing else is left
	for _, f := range b.files() {
		if strings.HasPrefix(f, "etc/keepalived/") || strings.HasPrefix(f, "etc/sysctl.d/") {
			t.Errorf("left behind: %s", f)
		}
	}
	// idempotent
	out, code = b.run(text)
	if code != 0 || !strings.Contains(out, "Already removed") {
		t.Fatalf("second run: %d\n%s", code, out)
	}
}

func TestSandboxRemoveFirewalldOnlyWhenPresent(t *testing.T) {
	b, _ := installed(t, false)
	b.set("fwd", true) // active, but the rule is not there
	out, code := b.run(offScript(t, b, ScriptKindRemove, offIn()))
	if code != 0 {
		t.Fatalf("%d\n%s", code, out)
	}
	if strings.Contains(b.calls(), "--remove-rich-rule") {
		t.Error("removed a rule that was not there")
	}
}

func TestSandboxRemoveWithoutMarkerRemovesNothing(t *testing.T) {
	b := newSandbox(t)
	useOffStubs(b)
	b.host("ens18", "192.0.2.12", false, "192.0.2.10")
	mine := "# my own keepalived\nvrrp_instance X {}\n"
	b.write("etc/keepalived/keepalived.conf", mine)
	b.write("etc/sysctl.d/60-dunree-vip.conf", "net.ipv4.ip_nonlocal_bind = 1\n")
	b.set("active", true)
	out, code := b.run(offScript(t, b, ScriptKindRemove, offIn()))
	if code != 0 || !strings.Contains(out, "This server was not set up by Dunree, nothing removed") {
		t.Fatalf("%d\n%s", code, out)
	}
	if b.read("etc/keepalived/keepalived.conf") != mine || !hasFile(b, "etc/sysctl.d/60-dunree-vip.conf") {
		t.Error("files changed")
	}
	if strings.Contains(b.calls(), "systemctl stop") {
		t.Error("stopped a keepalived that is not Dunree's")
	}
}

func TestSandboxRemoveKeepsForeignFiles(t *testing.T) {
	b, _ := installed(t, true)
	// the user replaced the config, extended the sysctl file and added their own ufw lines
	b.write("etc/keepalived/keepalived.conf", "# my own\nglobal_defs {}\n")
	b.write("etc/sysctl.d/60-dunree-vip.conf", "net.ipv4.ip_nonlocal_bind = 1\nvm.swappiness = 1\n")
	rules := b.read("etc/ufw/before.rules")
	mixed := "# my first line\n" + strings.Replace(rules, "COMMIT\n", "-A ufw-before-input -p tcp --dport 2222 -j ACCEPT\nCOMMIT\n", 1)
	b.write("etc/ufw/before.rules", mixed)
	out, code := b.run(offScript(t, b, ScriptKindRemove, offIn()))
	if code != 0 {
		t.Fatalf("%d\n%s", code, out)
	}
	if b.read("etc/keepalived/keepalived.conf") != "# my own\nglobal_defs {}\n" {
		t.Error("foreign keepalived.conf changed")
	}
	if !strings.Contains(out, "Kept ") || !strings.Contains(out, "not Dunree's") {
		t.Errorf("no note about the kept file:\n%s", out)
	}
	if !hasFile(b, "etc/sysctl.d/60-dunree-vip.conf") {
		t.Error("foreign sysctl file removed")
	}
	got := b.read("etc/ufw/before.rules")
	if strings.Contains(got, "dunree-vip") || !strings.Contains(got, "# my first line\n") || !strings.Contains(got, "--dport 2222") {
		t.Errorf("rules:\n%s", got)
	}
	if hasFile(b, "etc/keepalived/dunree-installed") {
		t.Error("marker left")
	}
}

func TestSandboxRemoveUFWReloadFailureRestores(t *testing.T) {
	b, _ := installed(t, true)
	before := b.read("etc/ufw/before.rules")
	b.set("ufw-fail", true)
	out, code := b.run(offScript(t, b, ScriptKindRemove, offIn()))
	if code == 0 || !strings.Contains(out, "ufw did not accept the change") || !strings.Contains(out, "What to do:") {
		t.Fatalf("%d\n%s", code, out)
	}
	if b.read("etc/ufw/before.rules") != before {
		t.Error("old rules not restored")
	}
}

func TestOffInputFrom(t *testing.T) {
	s := fixture4()
	ifs := envFor("192.0.2.12/24").Interfaces
	in, err := OffInputFrom(Marker{}, false, &s, nil, ifs)
	if err != nil || in.Label != "node-b" || in.Addr != "192.0.2.12" || in.Iface != "ens18" || in.VIP != "192.0.2.10" {
		t.Fatalf("%+v %v", in, err)
	}
	// no settings (after Start over): the marker is enough
	mk := Marker{Fingerprint: "abcdef01", Member: "192.0.2.12", VIP: "192.0.2.10"}
	in, err = OffInputFrom(mk, true, nil, nil, ifs)
	if err != nil || in.VIP != "192.0.2.10" || in.Addr != "192.0.2.12" || in.Iface != "ens18" || in.Label != "192.0.2.12" {
		t.Fatalf("%+v %v", in, err)
	}
	if _, err := ScriptOff(ScriptKindOff, in); err != nil {
		t.Fatal(err)
	}
	if _, err := OffInputFrom(Marker{}, false, nil, nil, ifs); err == nil {
		t.Error("no settings and no marker must fail")
	}
}

// The stop scripts are POSIX sh: the same run works under dash and busybox ash.
func TestSandboxRemoveUnderOtherShells(t *testing.T) {
	ran := 0
	for _, name := range []string{"dash", "busybox"} {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Logf("%s is not installed: skipped", name)
			continue
		}
		if name == "busybox" && os.Getuid() != 0 {
			// busybox ash runs id/cp/mv as built-in applets, so the stub id cannot play root
			t.Log("busybox: runs only as root here (syntax is checked in TestScriptOffSyntaxAndEnvelope)")
			continue
		}
		ran++
		b, _ := installed(t, true)
		b.set("fwd", true)
		b.set("fwd-has", true)
		sh := filepath.Join(b.tool, "sh")
		os.Remove(sh)
		os.Symlink(p, sh) // busybox picks the applet from the name "sh"
		out, code := b.run(offScript(t, b, ScriptKindRemove, offIn()))
		if code != 0 || hasFile(b, "etc/keepalived/dunree-installed") || b.read("etc/ufw/before.rules") != rulesFile {
			t.Errorf("%s: %d\n%s", name, code, out)
		}
		out, code = b.run(offScript(t, b, ScriptKindRemove, offIn()))
		if code != 0 || !strings.Contains(out, "Already removed") {
			t.Errorf("%s second run: %d\n%s", name, code, out)
		}
	}
	if ran == 0 {
		t.Skip("neither dash nor busybox is installed")
	}
}

// scriptGolden is golden() with its own extension: the *.golden files are
// keepalived configs and are fed to keepalived -t by another test.
func scriptGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		os.WriteFile(path, []byte(got), 0o644)
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("missing %s (run go test -update): %v", path, err)
	}
	if string(want) != got {
		t.Errorf("%s differs from the golden file", name)
	}
}

// A failed firewall cleanup must not look like "already removed" on the
// second paste: the marker is the last thing deleted.
func TestSandboxRemoveRetriesAfterFirewallFailure(t *testing.T) {
	b, _ := installed(t, true)
	text := offScript(t, b, ScriptKindRemove, offIn())
	b.set("ufw-fail", true)
	out, code := b.run(text)
	if code == 0 {
		t.Fatalf("expected a failure\n%s", out)
	}
	if !hasFile(b, "etc/keepalived/dunree-installed") {
		t.Fatal("marker deleted before the firewall cleanup finished")
	}
	b.set("ufw-fail", false)
	out, code = b.run(text)
	if code != 0 || strings.Contains(out, "Already removed") {
		t.Fatalf("second run: %d\n%s", code, out)
	}
	if strings.Contains(b.read("etc/ufw/before.rules"), "dunree-vip") {
		t.Errorf("block still there:\n%s", b.read("etc/ufw/before.rules"))
	}
	if hasFile(b, "etc/keepalived/dunree-installed") {
		t.Error("marker left after a complete run")
	}
	// and now it really is done
	out, code = b.run(text)
	if code != 0 || !strings.Contains(out, "Already removed") {
		t.Fatalf("third run: %d\n%s", code, out)
	}
}

// A hand-edited block without its END line must not eat the rest of the file.
func TestSandboxRemoveLeavesUnterminatedBlockAlone(t *testing.T) {
	b, _ := installed(t, false)
	broken := "*filter\n-A ufw-before-input -i lo -j ACCEPT\n# BEGIN dunree-vip\n-A ufw-before-input -p vrrp -j ACCEPT\nCOMMIT\n"
	b.write("etc/ufw/before.rules", broken)
	out, code := b.run(offScript(t, b, ScriptKindRemove, offIn()))
	if code == 0 || !strings.Contains(out, "no matching # END dunree-vip") || !strings.Contains(out, "What to do:") {
		t.Fatalf("%d\n%s", code, out)
	}
	if b.read("etc/ufw/before.rules") != broken {
		t.Errorf("file was rewritten:\n%s", b.read("etc/ufw/before.rules"))
	}
	if !hasFile(b, "etc/keepalived/dunree-installed") {
		t.Error("marker removed although the cleanup did not finish")
	}
}

// The installer must refuse too (it cannot find where to add its block).
func TestSandboxInstallerKeepsUnterminatedBlock(t *testing.T) {
	b, s := readyBackup(t)
	useOffStubs(b)
	b.set("will-hold", true)
	b.set("ufw-active", true)
	broken := "*filter\n-A ufw-before-input -i lo -j ACCEPT\n# BEGIN dunree-vip\n-A ufw-before-input -p vrrp -j ACCEPT\nCOMMIT\n"
	b.write("etc/ufw/before.rules", broken)
	env := envFor("192.0.2.12/24")
	env.Listener.BoundAddr = "192.0.2.10"
	so, err := script(&s, nil, env, -1, nil, b.root, ScriptOpts{})
	if err != nil {
		t.Fatal(err)
	}
	b.run(so.Inner)
	if b.read("etc/ufw/before.rules") != broken {
		t.Errorf("installer rewrote an unterminated file:\n%s", b.read("etc/ufw/before.rules"))
	}
}
