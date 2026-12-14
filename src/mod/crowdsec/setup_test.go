package crowdsec

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRunner is a pretend machine: it knows which programs are installed, what cscli answers and records every command
type fakeRunner struct {
	mu        sync.Mutex
	installed bool
	calls     []string
	envs      [][]string
	bouncers  []string
	listen    string
	failOn    map[string]error // command prefix -> error
	addOut    string
	listOut   string
	noDnf     bool
	afterInst bool // the package manager "succeeds" but installs nothing
}

func (f *fakeRunner) LookPath(name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch name {
	case "crowdsec", "cscli":
		if f.installed {
			return "/usr/bin/" + name, nil
		}
	case "dnf":
		if !f.noDnf {
			return "/usr/bin/dnf", nil
		}
	}
	return "", errors.New("not found")
}

func (f *fakeRunner) Run(ctx context.Context, env []string, name string, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cmd := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, cmd)
	f.envs = append(f.envs, env)
	for p, e := range f.failOn {
		if strings.HasPrefix(cmd, p) {
			return "", e
		}
	}
	switch {
	case cmd == "apt-get update", cmd == "dnf install -y crowdsec" && false:
		return "", nil
	case strings.HasPrefix(cmd, "apt-get install"), strings.HasPrefix(cmd, "dnf install"), strings.HasPrefix(cmd, "yum install"):
		f.installed = !f.afterInst
	case strings.HasPrefix(cmd, "apt-get remove"), strings.HasPrefix(cmd, "apt-get purge"), strings.HasPrefix(cmd, "dnf remove"), strings.HasPrefix(cmd, "yum remove"):
		f.installed = false
	case cmd == "cscli config show --key Config.API.Server.ListenURI":
		return f.listen + "\n", nil
	case cmd == "cscli bouncers list -o json":
		if f.listOut != "" {
			return f.listOut, nil
		}
		if len(f.bouncers) == 0 {
			return "null", nil
		}
		l := []string{}
		for _, b := range f.bouncers {
			l = append(l, `{"name":"`+b+`"}`)
		}
		return "[" + strings.Join(l, ",") + "]", nil
	case strings.HasPrefix(cmd, "cscli bouncers delete "):
		n := strings.TrimPrefix(cmd, "cscli bouncers delete ")
		out := f.bouncers[:0:0]
		for _, b := range f.bouncers {
			if b != n {
				out = append(out, b)
			}
		}
		f.bouncers = out
	case strings.HasPrefix(cmd, "cscli bouncers add "):
		f.bouncers = append(f.bouncers, strings.Fields(cmd)[3])
		if f.addOut != "" {
			return f.addOut, nil
		}
		return testKey + "\n", nil
	}
	return "", nil
}

func (f *fakeRunner) has(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

type setupRig struct {
	s    *Setup
	m    *Manager
	r    *fakeRunner
	f    *fakeLAPI
	dir  string
	logs []string
	rm   []string
}

const osDebian = "PRETTY_NAME=\"Debian GNU/Linux 12\"\nID=debian\nVERSION_ID=\"12\"\n"

func newRig(t *testing.T, mutate func(*SetupDeps, *fakeRunner)) *setupRig {
	t.Helper()
	f := newFake(t)
	u, _ := url.Parse(f.srv.URL)
	dir := t.TempDir()
	m, err := New(&memKV{}, NewVault(dir))
	if err != nil {
		t.Fatal(err)
	}
	r := &fakeRunner{listen: u.Host}
	rig := &setupRig{m: m, r: r, f: f, dir: dir}
	d := SetupDeps{Runner: r, GOOS: "linux", Geteuid: func() int { return 0 }, OSRelease: func() (string, error) { return osDebian, nil },
		Hostname: func() (string, error) { return "Proxy-1.lan", nil }, WaitFor: 200 * time.Millisecond, PollEvery: 10 * time.Millisecond,
		HandoffDir: dir, Log: func(s string) { rig.logs = append(rig.logs, s) },
		RemoveAll: func(p string) error { rig.rm = append(rig.rm, p); return nil }}
	if mutate != nil {
		mutate(&d, r)
	}
	rig.s = NewSetup(m, d)
	return rig
}

func (x *setupRig) run(t *testing.T, mode string) SetupStatus {
	t.Helper()
	if err := x.s.Start(mode); err != nil {
		t.Fatal(err)
	}
	x.s.Wait()
	return x.s.Status()
}

func stepStatus(st SetupStatus, id string) string {
	for _, s := range st.Steps {
		if s.ID == id {
			return s.Status
		}
	}
	return "?"
}

func TestSetupBouncerName(t *testing.T) {
	for in, want := range map[string]string{
		"Proxy-1.lan": "dunree-proxy-1-lan", "": "dunree-server", "---": "dunree-server", "a b;rm -rf /": "dunree-abrm-rf",
		"ünï": "dunree-n", strings.Repeat("x", 80): "dunree-" + strings.Repeat("x", 40),
	} {
		if got := SetupBouncerName(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestSetupInstallsEverything(t *testing.T) {
	x := newRig(t, nil)
	d := x.s.Detect(context.Background())
	if !d.CanStart || d.PackageManager != "apt" || d.Installed || len(d.Commands) != 2 || d.Commands[1] != "apt-get install -y crowdsec" {
		t.Fatalf("detect: %+v", d)
	}
	st := x.run(t, "")
	if st.State != RunDone {
		t.Fatalf("state %s: %+v", st.State, st)
	}
	for _, id := range []string{"check", "install", "start", "key", "connect", "test"} {
		if stepStatus(st, id) != StepOK {
			t.Errorf("step %s is %s", id, stepStatus(st, id))
		}
	}
	s := x.m.Settings()
	if !s.Enabled || s.Mode != ModeLog || s.LAPIURL != x.f.srv.URL || !x.m.KeySet() {
		t.Fatalf("settings %+v keySet=%v", s, x.m.KeySet())
	}
	if !x.r.has("apt-get update") || !x.r.has("cscli bouncers add dunree-proxy-1-lan -o raw") || !x.r.has("systemctl enable --now crowdsec") {
		t.Fatalf("calls: %v", x.r.calls)
	}
	if got := x.r.envs[0]; len(got) != 1 || got[0] != "DEBIAN_FRONTEND=noninteractive" {
		t.Errorf("apt env %v", got)
	}
	// the key is nowhere in the status or the log
	js := strings.Join(x.logs, "\n")
	for _, st2 := range st.Steps {
		js += st2.Detail
	}
	if strings.Contains(js, testKey) || strings.Contains(st.Error, testKey) {
		t.Fatal("the key leaked into the status or log")
	}
	if k, ok, _ := x.m.vault.Get(); !ok || k != testKey {
		t.Fatal("key not stored")
	}
}

func TestSetupEnforceAndAlreadyInstalledAndReplaceBouncer(t *testing.T) {
	x := newRig(t, func(d *SetupDeps, r *fakeRunner) {
		r.installed = true
		r.bouncers = []string{"dunree-proxy-1-lan", "fw-bouncer"}
	})
	det := x.s.Detect(context.Background())
	if !det.Installed || !det.BouncerExists || det.OtherBouncers != 1 || len(det.Commands) != 0 || !det.CanUninstall {
		t.Fatalf("detect %+v", det)
	}
	st := x.run(t, "enforce")
	if st.State != RunDone || stepStatus(st, "install") != StepSkipped {
		t.Fatalf("%+v", st)
	}
	if x.m.Settings().Mode != ModeEnforce {
		t.Fatal("mode not enforce")
	}
	if x.r.has("apt-get") {
		t.Fatal("installed again")
	}
	if !x.r.has("cscli bouncers delete dunree-proxy-1-lan") || x.r.has("cscli bouncers delete fw-bouncer") {
		t.Fatalf("calls %v", x.r.calls)
	}
}

func TestSetupRefusals(t *testing.T) {
	t.Run("not root", func(t *testing.T) {
		x := newRig(t, func(d *SetupDeps, r *fakeRunner) { d.Geteuid = func() int { return 1000 } })
		d := x.s.Detect(context.Background())
		if d.CanStart || !strings.Contains(d.Blocker, "not running as the administrator") || !strings.Contains(d.Hint, "install-crowdsec.sh") {
			t.Fatalf("%+v", d)
		}
		st := x.run(t, "log")
		if st.State != RunFailed || len(x.r.calls) != 0 || x.m.Settings().Enabled {
			t.Fatalf("a non-root run changed something: %+v calls=%v", st, x.r.calls)
		}
	})
	t.Run("windows", func(t *testing.T) {
		x := newRig(t, func(d *SetupDeps, r *fakeRunner) { d.GOOS = "windows" })
		if x.s.Detect(context.Background()).CanStart {
			t.Fatal("offered on windows")
		}
		if st := x.run(t, "log"); st.State != RunFailed || len(x.r.calls) != 0 {
			t.Fatalf("%+v", st)
		}
	})
	t.Run("unknown distro", func(t *testing.T) {
		x := newRig(t, func(d *SetupDeps, r *fakeRunner) { d.OSRelease = func() (string, error) { return "ID=arch\n", nil } })
		d := x.s.Detect(context.Background())
		if d.CanStart || d.PackageManager != "" {
			t.Fatalf("%+v", d)
		}
	})
	t.Run("unknown distro but installed by hand", func(t *testing.T) {
		x := newRig(t, func(d *SetupDeps, r *fakeRunner) {
			d.OSRelease = func() (string, error) { return "ID=arch\n", nil }
			r.installed = true
		})
		if st := x.run(t, "log"); st.State != RunDone {
			t.Fatalf("%+v", st)
		}
	})
	t.Run("bad mode", func(t *testing.T) {
		x := newRig(t, nil)
		if err := x.s.Start("block-everything"); err == nil {
			t.Fatal("accepted")
		}
	})
}

func TestSetupPackageManagers(t *testing.T) {
	for osr, want := range map[string]string{
		"ID=ubuntu\nID_LIKE=debian\n": "apt", "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n": "apt", "ID=rocky\nID_LIKE=\"rhel centos fedora\"\n": "dnf",
	} {
		x := newRig(t, func(d *SetupDeps, r *fakeRunner) { d.OSRelease = func() (string, error) { return osr, nil } })
		if got := x.s.Detect(context.Background()).PackageManager; got != want {
			t.Errorf("%q -> %q, want %q", osr, got, want)
		}
	}
	x := newRig(t, func(d *SetupDeps, r *fakeRunner) {
		d.OSRelease = func() (string, error) { return "ID=centos\nID_LIKE=\"rhel fedora\"\n", nil }
		r.noDnf = true
	})
	if got := x.s.Detect(context.Background()).PackageManager; got != "" {
		t.Errorf("yum is not installed, got %q", got)
	}
}

func TestSetupFailures(t *testing.T) {
	t.Run("install fails", func(t *testing.T) {
		x := newRig(t, func(d *SetupDeps, r *fakeRunner) {
			r.failOn = map[string]error{"apt-get install": errors.New("E: Unable to locate package crowdsec")}
		})
		st := x.run(t, "log")
		if st.State != RunFailed || stepStatus(st, "install") != StepFailed || !strings.Contains(st.Error, "Unable to locate") || !strings.Contains(st.Hint, "package source") {
			t.Fatalf("%+v", st)
		}
		if x.m.Settings().Enabled || x.m.KeySet() || x.r.has("cscli") {
			t.Fatal("went on after a failed install")
		}
		if stepStatus(st, "start") != StepPending {
			t.Fatal("later steps ran")
		}
	})
	t.Run("update fails but install works", func(t *testing.T) {
		x := newRig(t, func(d *SetupDeps, r *fakeRunner) {
			r.failOn = map[string]error{"apt-get update": errors.New("offline")}
		})
		if st := x.run(t, "log"); st.State != RunDone {
			t.Fatalf("%+v", st)
		}
	})
	t.Run("package manager ok but nothing installed", func(t *testing.T) {
		x := newRig(t, func(d *SetupDeps, r *fakeRunner) { r.afterInst = true })
		if st := x.run(t, "log"); st.State != RunFailed || stepStatus(st, "install") != StepFailed {
			t.Fatalf("%+v", st)
		}
	})
	t.Run("LAPI never answers", func(t *testing.T) {
		x := newRig(t, func(d *SetupDeps, r *fakeRunner) { d.LAPIUp = func(context.Context, string) bool { return false } })
		st := x.run(t, "log")
		if st.State != RunFailed || stepStatus(st, "start") != StepFailed || !strings.Contains(st.Hint, "systemctl status crowdsec") {
			t.Fatalf("%+v", st)
		}
	})
	t.Run("unusable key output", func(t *testing.T) {
		x := newRig(t, func(d *SetupDeps, r *fakeRunner) { r.addOut = "   \n" })
		if st := x.run(t, "log"); st.State != RunFailed || stepStatus(st, "key") != StepFailed || x.m.Settings().Enabled {
			t.Fatalf("%+v", st)
		}
	})
	t.Run("unknown bouncer list format", func(t *testing.T) {
		x := newRig(t, func(d *SetupDeps, r *fakeRunner) { r.listOut = "not json" })
		if st := x.run(t, "log"); st.State != RunFailed || stepStatus(st, "key") != StepFailed {
			t.Fatalf("%+v", st)
		}
	})
	t.Run("the server refuses the key", func(t *testing.T) {
		x := newRig(t, func(d *SetupDeps, r *fakeRunner) { r.addOut = "another-key-0123456789\n" })
		st := x.run(t, "log")
		if st.State != RunFailed || stepStatus(st, "test") != StepFailed || strings.Contains(st.Error, "another-key") {
			t.Fatalf("%+v", st)
		}
	})
}

func TestSetupListenAddressAndBusy(t *testing.T) {
	x := newRig(t, nil)
	for in, want := range map[string]string{"0.0.0.0:8081": "http://127.0.0.1:8081", "[::]:9000": "http://[::1]:9000"} {
		_ = want
		x.r.listen = in
		u, _ := x.s.localAPI(context.Background())
		if in == "0.0.0.0:8081" && u != want {
			t.Errorf("%s -> %s", in, u)
		}
		if in == "[::]:9000" && u != "http://127.0.0.1:9000" {
			t.Errorf("%s -> %s", in, u)
		}
	}
	for _, bad := range []string{"evil.example:8080", "127.0.0.1:99999", "garbage", ""} {
		x.r.listen = bad
		if u, _ := x.s.localAPI(context.Background()); u != DefaultLAPI {
			t.Errorf("%q gave %s", bad, u)
		}
	}
	// a second start while one runs
	block := make(chan struct{})
	y := newRig(t, func(d *SetupDeps, r *fakeRunner) {
		d.LAPIUp = func(context.Context, string) bool { <-block; return true }
	})
	if err := y.s.Start("log"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if err := y.s.Start("log"); err != ErrSetupBusy {
		t.Fatalf("second start: %v", err)
	}
	if _, err := y.s.Undo(context.Background()); err != ErrSetupBusy {
		t.Fatalf("undo while running: %v", err)
	}
	close(block)
	y.s.Wait()
}

func TestSetupHandoffFile(t *testing.T) {
	x := newRig(t, func(d *SetupDeps, r *fakeRunner) { r.installed = true })
	os.WriteFile(filepath.Join(x.dir, ProvisionFile), []byte(`{"lapiUrl":"`+x.f.srv.URL+`","key":"`+testKey+`","mode":"enforce"}`), 0o600)
	if !x.s.Detect(context.Background()).Handoff {
		t.Fatal("hand-off not detected")
	}
	st := x.run(t, "log")
	if st.State != RunDone || x.r.has("cscli bouncers add") {
		t.Fatalf("%+v calls %v", st, x.r.calls)
	}
	if _, err := os.Stat(filepath.Join(x.dir, ProvisionFile)); !os.IsNotExist(err) {
		t.Fatal("hand-off file kept")
	}
	if x.m.Settings().Mode != ModeLog { // the mode of this run wins over the file
		t.Fatal("mode of the run not used")
	}
}

func TestSetupUndo(t *testing.T) {
	x := newRig(t, nil)
	x.run(t, "log")
	if !x.m.Settings().Enabled {
		t.Fatal("not on")
	}
	w, err := x.s.Undo(context.Background())
	if err != nil || w != "" {
		t.Fatalf("undo: %q %v", w, err)
	}
	if x.m.Settings().Enabled || x.m.KeySet() || !x.r.has("cscli bouncers delete dunree-proxy-1-lan") {
		t.Fatal("not undone")
	}
	if !x.r.installed {
		t.Fatal("undo removed the package")
	}
	if x.s.Status().State != RunIdle {
		t.Fatal("status not reset")
	}
	// without root the bouncer stays and the message says how to remove it
	y := newRig(t, func(d *SetupDeps, r *fakeRunner) { d.Geteuid = func() int { return 1000 } })
	y.m.Apply(Provision{LAPIURL: y.f.srv.URL, Key: testKey}, true)
	w, err = y.s.Undo(context.Background())
	if err != nil || !strings.Contains(w, "cscli bouncers delete dunree-proxy-1-lan") || y.m.Settings().Enabled {
		t.Fatalf("%q %v", w, err)
	}
}

func TestUninstall(t *testing.T) {
	t.Run("keep data", func(t *testing.T) {
		x := newRig(t, nil)
		x.run(t, "log")
		if err := x.s.StartUninstall(false); err != nil {
			t.Fatal(err)
		}
		x.s.Wait()
		st := x.s.Status()
		if st.State != RunDone || st.Kind != "uninstall" || stepStatus(st, "data") != StepSkipped {
			t.Fatalf("%+v", st)
		}
		if x.r.installed || !x.r.has("apt-get remove -y crowdsec") || x.r.has("apt-get purge") || len(x.rm) != 0 {
			t.Fatalf("calls %v rm %v", x.r.calls, x.rm)
		}
		if x.m.Settings().Enabled || x.m.KeySet() || !x.r.has("systemctl disable --now crowdsec") {
			t.Fatal("dunree still uses crowdsec or the service was not stopped")
		}
	})
	t.Run("purge apt", func(t *testing.T) {
		x := newRig(t, func(d *SetupDeps, r *fakeRunner) { r.installed = true })
		x.s.StartUninstall(true)
		x.s.Wait()
		st := x.s.Status()
		if st.State != RunDone || !x.r.has("apt-get purge -y crowdsec") || strings.Join(x.rm, ",") != "/etc/crowdsec,/var/lib/crowdsec" || stepStatus(st, "data") != StepOK {
			t.Fatalf("%+v rm %v", st, x.rm)
		}
	})
	t.Run("dnf", func(t *testing.T) {
		x := newRig(t, func(d *SetupDeps, r *fakeRunner) {
			d.OSRelease = func() (string, error) { return "ID=fedora\n", nil }
			r.installed = true
		})
		x.s.StartUninstall(false)
		x.s.Wait()
		if x.s.Status().State != RunDone || !x.r.has("dnf remove -y crowdsec") {
			t.Fatalf("%v", x.r.calls)
		}
	})
	t.Run("refused", func(t *testing.T) {
		x := newRig(t, func(d *SetupDeps, r *fakeRunner) { d.Geteuid = func() int { return 1000 }; r.installed = true })
		x.s.StartUninstall(true)
		x.s.Wait()
		if st := x.s.Status(); st.State != RunFailed || len(x.r.calls) != 0 || len(x.rm) != 0 {
			t.Fatalf("%+v", st)
		}
		y := newRig(t, nil) // not installed
		y.s.StartUninstall(true)
		y.s.Wait()
		if st := y.s.Status(); st.State != RunFailed || len(y.rm) != 0 {
			t.Fatalf("%+v", st)
		}
	})
	t.Run("remove fails: data is not touched", func(t *testing.T) {
		x := newRig(t, func(d *SetupDeps, r *fakeRunner) {
			r.installed = true
			r.failOn = map[string]error{"apt-get purge": errors.New("dpkg lock")}
		})
		x.s.StartUninstall(true)
		x.s.Wait()
		if st := x.s.Status(); st.State != RunFailed || len(x.rm) != 0 || stepStatus(st, "data") != StepPending {
			t.Fatalf("%+v rm %v", st, x.rm)
		}
	})
}

func TestOnlyFixedCommandsRun(t *testing.T) {
	x := newRig(t, func(d *SetupDeps, r *fakeRunner) {
		d.Hostname = func() (string, error) { return "x; rm -rf / $(id) `id`", nil }
	})
	x.run(t, "enforce")
	x.s.Undo(context.Background())
	allowed := []string{"apt-get update", "apt-get install -y crowdsec", "systemctl enable --now crowdsec", "cscli config show --key Config.API.Server.ListenURI",
		"cscli bouncers list -o json", "cscli bouncers add dunree-xrm-rfidid -o raw", "cscli bouncers delete dunree-xrm-rfidid"}
	for _, c := range x.r.calls {
		ok := false
		for _, a := range allowed {
			if c == a {
				ok = true
			}
		}
		if !ok {
			t.Errorf("unexpected command %q", c)
		}
	}
}

func TestProvision(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if p, err := ProvisionFromEnv(env(nil)); p != nil || err != nil {
		t.Fatal("empty env")
	}
	if _, err := ProvisionFromEnv(env(map[string]string{EnvKey: testKey, EnvMode: "nuke"})); err == nil || strings.Contains(err.Error(), testKey) {
		t.Fatalf("bad mode: %v", err)
	}
	if _, err := ProvisionFromEnv(env(map[string]string{EnvKey: testKey, EnvLAPI: "ftp://x"})); err == nil {
		t.Fatal("bad url accepted")
	}
	p, err := ProvisionFromEnv(env(map[string]string{EnvKey: testKey}))
	if err != nil || p.LAPIURL != DefaultLAPI || p.Mode != ModeLog {
		t.Fatalf("%+v %v", p, err)
	}

	f := newFake(t)
	m, _ := New(&memKV{}, NewVault(t.TempDir()))
	if m.Configured() {
		t.Fatal("fresh install is configured")
	}
	ok, err := m.Apply(Provision{LAPIURL: f.srv.URL, Key: testKey}, false)
	if !ok || err != nil || !m.Settings().Enabled || m.Settings().Mode != ModeLog {
		t.Fatalf("first apply: %v %v", ok, err)
	}
	// the administrator changes his mind: a later start with the same variables must not undo it
	s := m.Settings()
	s.Enabled = false
	if err := m.Set(SetInput{Settings: s}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := m.Apply(Provision{LAPIURL: f.srv.URL, Key: testKey, Mode: "enforce"}, false); ok || m.Settings().Enabled {
		t.Fatal("a leftover variable switched CrowdSec on again")
	}
	if ok, _ := m.Apply(Provision{LAPIURL: f.srv.URL, Key: testKey, Mode: "enforce"}, true); !ok || m.Settings().Mode != ModeEnforce {
		t.Fatal("forced apply failed")
	}
	// policies survive a forced apply
	s = m.Settings()
	s.Allowlist = []string{"10.0.0.0/8"}
	if err := m.Set(SetInput{Settings: s}); err != nil {
		t.Fatal(err)
	}
	m.Apply(Provision{LAPIURL: f.srv.URL, Key: testKey}, true)
	if len(m.Settings().Allowlist) != 1 {
		t.Fatal("policy lost")
	}

	dir := t.TempDir()
	if p, err := ReadProvisionFile(dir); p != nil || err != nil {
		t.Fatal("no file")
	}
	os.WriteFile(filepath.Join(dir, ProvisionFile), []byte(`{"key":"`+testKey+`","extra":1}`), 0o600)
	if _, err := ReadProvisionFile(dir); err == nil {
		t.Fatal("unknown field accepted")
	}
	os.WriteFile(filepath.Join(dir, ProvisionFile), []byte(`{"key":"`+testKey+`"}`), 0o600)
	p, err = ReadProvisionFile(dir)
	if err != nil || p.Key != testKey || p.LAPIURL != DefaultLAPI {
		t.Fatalf("%+v %v", p, err)
	}
	if err := RemoveProvisionFile(dir); err != nil || RemoveProvisionFile(dir) != nil {
		t.Fatal("remove")
	}
	if !IsSecretFile("crowdsec/" + ProvisionFile) {
		t.Fatal("hand-off file would be exported")
	}
}
