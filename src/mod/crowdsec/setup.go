package crowdsec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

/*
	One-click setup (Security Center > CrowdSec). The administrator presses a button, Dunree (which runs as root on
	the usual installs) does what the CrowdSec documentation says, in this order, and tells what it did:

	  1. check       Linux, started as root (otherwise nothing is touched and the page says what to do instead)
	  2. install     the CrowdSec package, only when `crowdsec` and `cscli` are not on this machine yet
	  3. start       the service, then wait until its Local API answers
	  4. key         a bouncer called dunree-<host name> (an older one of that name is replaced); the key is read from
	                 the output of cscli once, handed to the vault and never logged, returned or kept in the status
	  5. connect     save address, key and mode (Manager.Apply, the same function the installer script and the
	                 container bundle end in)
	  6. test        one authenticated call to the Local API

	The commands are a fixed set, run with an argument list (no shell). No text typed by the user, no host name and no
	URL ever becomes a command or an argument, except the bouncer name, which is rebuilt from the host name with
	only a-z, 0-9 and "-" (SetupBouncerName). The package manager uses the sources the machine already has: Dunree adds
	no repository and contacts no address of its own. If the package is not in those sources the step says so and the
	administrator can add CrowdSec's source (guide) or install it by hand and press the button again.

	Undo switches CrowdSec off, removes the stored key and deletes the bouncer on the CrowdSec side. It never
	uninstalls the package.

	Everything that touches the machine goes through Runner and the small functions in SetupDeps, so the tests
	run it all with fakes. NOT verified against a real CrowdSec in this repository (no root, no package access in the
	build environment): the cscli output format (`bouncers add -o raw` prints the key, `bouncers list -o json` is a
	list with a "name" field, `config show --key Config.API.Server.ListenURI` prints host:port) is taken from the
	CrowdSec documentation, and every parse step fails with a plain message instead of guessing.
*/

// Step states
const (
	StepPending = "pending"
	StepRunning = "running"
	StepOK      = "ok"
	StepSkipped = "skipped"
	StepWarn    = "warn"
	StepFailed  = "failed"
)

// Run states
const (
	RunIdle    = "idle"
	RunRunning = "running"
	RunDone    = "done"
	RunFailed  = "failed"
)

// Runner runs the fixed commands. The real one (ExecRunner) starts a program without a shell.
type Runner interface {
	LookPath(name string) (string, error)
	// Run returns the standard output. On failure the error text holds the last lines of the output of the program.
	Run(ctx context.Context, env []string, name string, args ...string) (string, error)
}

// ExecRunner runs real programs
type ExecRunner struct{}

func (ExecRunner) LookPath(name string) (string, error) { return exec.LookPath(name) }

// limitedBuf keeps at most max bytes (the rest is dropped) so a chatty program cannot fill memory
type limitedBuf struct {
	bytes.Buffer
	max int
}

func (b *limitedBuf) Write(p []byte) (int, error) {
	n := len(p)
	if room := b.max - b.Len(); room > 0 {
		if len(p) > room {
			p = p[:room]
		}
		b.Buffer.Write(p)
	}
	return n, nil
}

func (ExecRunner) Run(ctx context.Context, env []string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.WaitDelay = 5 * time.Second
	var out, errb limitedBuf
	out.max, errb.max = 64<<10, 16<<10
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return out.String(), errors.New("it took too long and was stopped")
		}
		return out.String(), errors.New(lastLines(errb.String()+"\n"+out.String(), 400, err))
	}
	return out.String(), nil
}

// lastLines shortens program output for a message
func lastLines(s string, max int, fallback error) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback.Error()
	}
	lines := strings.Split(s, "\n")
	if len(lines) > 4 {
		lines = lines[len(lines)-4:]
	}
	s = strings.TrimSpace(strings.Join(lines, " / "))
	if len(s) > max {
		s = s[len(s)-max:]
	}
	return s
}

// SetupStep is one line of the progress list
type SetupStep struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// SetupStatus is the progress of a run (or the result of the last one)
type SetupStatus struct {
	State    string      `json:"state"`
	Kind     string      `json:"kind,omitempty"` // setup or uninstall
	Mode     string      `json:"mode,omitempty"`
	Purge    bool        `json:"purge,omitempty"` // uninstall: the configuration and data go too
	Steps    []SetupStep `json:"steps"`
	Error    string      `json:"error,omitempty"` // plain words: what failed
	Hint     string      `json:"hint,omitempty"`  // plain words: what to do about it
	Started  time.Time   `json:"started,omitempty"`
	Finished time.Time   `json:"finished,omitempty"`
}

// SetupDetect is what the page needs to decide what to show before anything is changed
type SetupDetect struct {
	Supported      bool     `json:"supported"`      // Linux
	Root           bool     `json:"root"`           // Dunree can install software and call cscli
	PackageManager string   `json:"packageManager"` // apt, dnf, yum or ""
	Installed      bool     `json:"installed"`      // crowdsec and cscli are both on this machine
	LAPIListening  bool     `json:"lapiListening"`  // something answers on the default address
	LAPIURL        string   `json:"lapiUrl"`
	Enabled        bool     `json:"enabled"` // CrowdSec is already switched on in Dunree
	KeySet         bool     `json:"keySet"`  // and a key is stored
	Mode           string   `json:"mode"`    // current mode
	BouncerName    string   `json:"bouncerName"`
	BouncerExists  bool     `json:"bouncerExists"` // a bouncer of that name is registered at CrowdSec (only known as root with cscli)
	OtherBouncers  int      `json:"otherBouncers"` // bouncers of other programs (a firewall bouncer, another proxy) that use the same CrowdSec
	CanUninstall   bool     `json:"canUninstall"`  // Linux, root, a known package manager and CrowdSec is installed
	Handoff        bool     `json:"handoff"`       // the installer script left a hand-off file
	Commands       []string `json:"commands"`      // what the install step would run (empty when nothing is to be installed)
	Running        bool     `json:"running"`
	CanStart       bool     `json:"canStart"`
	Blocker        string   `json:"blocker,omitempty"` // plain words: why the button is not offered
	Hint           string   `json:"hint,omitempty"`    // plain words: what to do instead
}

// SetupDeps are the parts of the machine the setup touches. NewSetup fills in the real ones.
type SetupDeps struct {
	Runner      Runner
	GOOS        string
	Geteuid     func() int
	OSRelease   func() (string, error)
	Hostname    func() (string, error)
	LAPIUp      func(ctx context.Context, hostport string) bool // is something listening
	WaitFor     time.Duration                                   // how long to wait for the Local API after the start (0 = 90 s)
	PollEvery   time.Duration                                   // 0 = 2 s
	HandoffDir  string                                          // folder of provision.json ("" = none)
	RemoveAll   func(path string) error                         // deletes the configuration and data folders of a purge (fixed paths only)
	Log         func(string)
	AuditNotify func(string)
}

// Setup runs the one-click setup. One run at a time.
type Setup struct {
	m *Manager
	d SetupDeps

	mu     sync.Mutex
	status SetupStatus
	cancel context.CancelFunc
	done   chan struct{}
}

// NewSetup uses the real machine for every dependency that is not set
func NewSetup(m *Manager, d SetupDeps) *Setup {
	if d.Runner == nil {
		d.Runner = ExecRunner{}
	}
	if d.GOOS == "" {
		d.GOOS = runtime.GOOS
	}
	if d.Geteuid == nil {
		d.Geteuid = os.Geteuid
	}
	if d.OSRelease == nil {
		d.OSRelease = func() (string, error) {
			b, err := os.ReadFile("/etc/os-release")
			return string(b), err
		}
	}
	if d.Hostname == nil {
		d.Hostname = os.Hostname
	}
	if d.LAPIUp == nil {
		d.LAPIUp = func(ctx context.Context, hostport string) bool {
			c, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", hostport)
			if err != nil {
				return false
			}
			c.Close()
			return true
		}
	}
	if d.WaitFor == 0 {
		d.WaitFor = 90 * time.Second
	}
	if d.PollEvery == 0 {
		d.PollEvery = 2 * time.Second
	}
	if d.RemoveAll == nil {
		d.RemoveAll = os.RemoveAll
	}
	if d.Log == nil {
		d.Log = func(string) {}
	}
	return &Setup{m: m, d: d, status: SetupStatus{State: RunIdle, Steps: []SetupStep{}}}
}

// SetupBouncerName is "dunree-" plus the host name reduced to a-z, 0-9 and "-" (at most 40 characters)
func SetupBouncerName(host string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(host) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '.' || r == '_':
			if b.Len() > 0 {
				b.WriteByte('-')
			}
		}
		if b.Len() >= 40 {
			break
		}
	}
	h := strings.Trim(b.String(), "-")
	if h == "" {
		h = "server"
	}
	return "dunree-" + h
}

// packageManager reads /etc/os-release (ID and ID_LIKE): apt for Debian and Ubuntu, dnf or yum for the Red Hat family
func (s *Setup) packageManager() string {
	if s.d.GOOS != "linux" {
		return ""
	}
	raw, err := s.d.OSRelease()
	if err != nil {
		return ""
	}
	ids := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || (k != "ID" && k != "ID_LIKE") {
			continue
		}
		for _, w := range strings.Fields(strings.Trim(strings.TrimSpace(v), `"'`)) {
			ids[strings.ToLower(w)] = true
		}
	}
	switch {
	case ids["debian"] || ids["ubuntu"]:
		return "apt"
	case ids["rhel"] || ids["fedora"] || ids["centos"] || ids["rocky"] || ids["almalinux"] || ids["amzn"]:
		if _, err := s.d.Runner.LookPath("dnf"); err == nil {
			return "dnf"
		}
		if _, err := s.d.Runner.LookPath("yum"); err == nil {
			return "yum"
		}
	}
	return ""
}

// installCommands are the commands the install step runs, as a list of argument lists
func installCommands(pm string) [][]string {
	switch pm {
	case "apt":
		return [][]string{{"apt-get", "update"}, {"apt-get", "install", "-y", "crowdsec"}}
	case "dnf":
		return [][]string{{"dnf", "install", "-y", "crowdsec"}}
	case "yum":
		return [][]string{{"yum", "install", "-y", "crowdsec"}}
	}
	return nil
}

func (s *Setup) installed() bool {
	_, e1 := s.d.Runner.LookPath("crowdsec")
	_, e2 := s.d.Runner.LookPath("cscli")
	return e1 == nil && e2 == nil
}

func (s *Setup) bouncerName() string {
	h, _ := s.d.Hostname()
	return SetupBouncerName(h)
}

// Detect looks at the machine without changing anything
func (s *Setup) Detect(ctx context.Context) SetupDetect {
	cur := s.m.Settings()
	d := SetupDetect{
		Supported: s.d.GOOS == "linux", Root: s.d.GOOS == "linux" && s.d.Geteuid() == 0,
		LAPIURL: DefaultLAPI, Enabled: cur.Enabled, KeySet: s.m.KeySet(), Mode: cur.Mode, BouncerName: s.bouncerName(), Commands: []string{},
	}
	if d.Mode == "" {
		d.Mode = ModeLog
	}
	d.PackageManager = s.packageManager()
	d.Installed = d.Supported && s.installed()
	d.LAPIListening = d.Supported && s.d.LAPIUp(ctx, "127.0.0.1:8080")
	if s.d.HandoffDir != "" {
		if p, _ := ReadProvisionFile(s.d.HandoffDir); p != nil {
			d.Handoff = true
		}
	}
	if d.Root && d.Installed {
		if names, err := s.bouncerNames(ctx); err == nil {
			for _, n := range names {
				if n == d.BouncerName {
					d.BouncerExists = true
				} else {
					d.OtherBouncers++
				}
			}
		}
	}
	d.CanUninstall = d.Root && d.Installed && d.PackageManager != ""
	if !d.Installed {
		for _, c := range installCommands(d.PackageManager) {
			d.Commands = append(d.Commands, strings.Join(c, " "))
		}
	}
	d.Running = s.Status().State == RunRunning
	switch {
	case !d.Supported:
		d.Blocker = "Automatic setup works on Linux servers only."
		d.Hint = "Install CrowdSec yourself (see the guide below), then connect it by hand."
	case !d.Root:
		d.Blocker = "Dunree is not running as the administrator (root) on this server, so it is not allowed to install software."
		d.Hint = "Run the installer script on the server instead: sudo tools/install/install-crowdsec.sh. Or install CrowdSec yourself and connect it by hand."
	case !d.Installed && d.PackageManager == "":
		d.Blocker = "This server's package manager is not one Dunree knows (it knows apt and dnf)."
		d.Hint = "Install CrowdSec yourself (see the guide below), then press the button again: Dunree will do the rest."
	case d.Running:
		d.Blocker = "A setup is already running."
	default:
		d.CanStart = true
	}
	return d
}

// Status returns a copy of the progress
func (s *Setup) Status() SetupStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status
	st.Steps = append([]SetupStep{}, s.status.Steps...)
	return st
}

// ErrSetupBusy is returned when a run is already going
var ErrSetupBusy = errors.New("a setup is already running")

func (s *Setup) setStep(id, status, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.status.Steps {
		if s.status.Steps[i].ID == id {
			s.status.Steps[i].Status, s.status.Steps[i].Detail = status, detail
			return
		}
	}
}

func (s *Setup) fail(id, msg, hint string) {
	s.setStep(id, StepFailed, msg)
	s.mu.Lock()
	s.status.State, s.status.Error, s.status.Hint, s.status.Finished = RunFailed, msg, hint, time.Now()
	s.mu.Unlock()
	s.d.Log("CrowdSec setup failed at " + id + ": " + msg)
}

var setupStepList = []SetupStep{
	{ID: "check", Label: "Check this server"},
	{ID: "install", Label: "Install CrowdSec"},
	{ID: "start", Label: "Start CrowdSec"},
	{ID: "key", Label: "Create a key for Dunree"},
	{ID: "connect", Label: "Connect Dunree"},
	{ID: "test", Label: "Test the connection"},
}

// begin sets up the progress list of a run and starts it in the background
func (s *Setup) begin(kind, mode string, purge bool, list []SetupStep, body func(ctx context.Context)) error {
	s.mu.Lock()
	if s.status.State == RunRunning {
		s.mu.Unlock()
		return ErrSetupBusy
	}
	steps := make([]SetupStep, len(list))
	for i, st := range list {
		st.Status = StepPending
		steps[i] = st
	}
	s.status = SetupStatus{State: RunRunning, Kind: kind, Mode: mode, Purge: purge, Steps: steps, Started: time.Now()}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	s.cancel, s.done = cancel, make(chan struct{})
	done := s.done
	s.mu.Unlock()
	go func() {
		defer close(done)
		defer cancel()
		body(ctx)
	}()
	return nil
}

// Start begins a run in the background. mode is "log" or "enforce". The caller has shown the commands and asked.
func (s *Setup) Start(mode string) error {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = ModeLog
	}
	if mode != ModeLog && mode != ModeEnforce {
		return errors.New("unknown mode (use log or enforce)")
	}
	return s.begin("setup", mode, false, setupStepList, func(ctx context.Context) { s.run(ctx, mode) })
}

// Wait blocks until the current run (if any) has ended (tests)
func (s *Setup) Wait() {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	if done != nil {
		<-done
	}
}

func (s *Setup) run(ctx context.Context, mode string) {
	// 1. check
	s.setStep("check", StepRunning, "")
	d := s.Detect(ctx)
	switch {
	case !d.Supported:
		s.fail("check", "Automatic setup works on Linux servers only.", d.Hint)
		return
	case !d.Root:
		s.fail("check", "Dunree is not running as the administrator (root), so it may not install software or call CrowdSec.", d.Hint)
		return
	}
	s.setStep("check", StepOK, "Linux, running as the administrator")

	// 2. install
	s.setStep("install", StepRunning, "")
	if d.Installed {
		s.setStep("install", StepSkipped, "CrowdSec is already installed on this server")
	} else {
		cmds := installCommands(d.PackageManager)
		if len(cmds) == 0 {
			s.fail("install", "This server's package manager is not one Dunree knows.", "Install CrowdSec yourself (see the guide), then press the button again.")
			return
		}
		env := []string{}
		if d.PackageManager == "apt" {
			env = append(env, "DEBIAN_FRONTEND=noninteractive")
		}
		for i, c := range cmds {
			ictx, cancel := context.WithTimeout(ctx, 12*time.Minute)
			_, err := s.d.Runner.Run(ictx, env, c[0], c[1:]...)
			cancel()
			if err != nil {
				if i == 0 && len(cmds) > 1 { // a failed package list update is not fatal: the install may still work
					s.d.Log("CrowdSec setup: " + strings.Join(c, " ") + " failed: " + err.Error())
					continue
				}
				s.fail("install", "Installing CrowdSec failed: "+err.Error(),
					"If this server has no internet access, or its package sources do not include CrowdSec, add CrowdSec's package source (see the guide) or install it by hand, then press the button again.")
				return
			}
		}
		if !s.installed() {
			s.fail("install", "The package manager finished, but CrowdSec is still not found on this server.", "Install CrowdSec by hand (see the guide), then press the button again.")
			return
		}
		s.setStep("install", StepOK, "Installed with "+d.PackageManager)
	}

	// 3. start and find the Local API
	s.setStep("start", StepRunning, "")
	if _, err := s.d.Runner.Run(ctx, nil, "systemctl", "enable", "--now", "crowdsec"); err != nil {
		s.d.Log("CrowdSec setup: systemctl enable --now crowdsec: " + err.Error()) // not fatal: it may run another way
	}
	lapi, hostport := s.localAPI(ctx)
	if !s.waitLAPI(ctx, hostport) {
		s.fail("start", "CrowdSec did not start answering on "+hostport+" within "+s.d.WaitFor.String()+".",
			"Check it with: systemctl status crowdsec. When it runs, press the button again.")
		return
	}
	s.setStep("start", StepOK, "CrowdSec answers on "+hostport)

	// 4. key (a hand-off file of the installer script counts too)
	s.setStep("key", StepRunning, "")
	var prov Provision
	havePending := false
	if s.d.HandoffDir != "" {
		if p, err := ReadProvisionFile(s.d.HandoffDir); err == nil && p != nil {
			prov, havePending = *p, true
			s.setStep("key", StepOK, "Using the key the installer script created")
		}
	}
	if !havePending {
		key, err := s.registerBouncer(ctx)
		if err != nil {
			s.fail("key", err.Error(), "Check that CrowdSec runs (systemctl status crowdsec) and press the button again.")
			return
		}
		prov.Key = key
		s.setStep("key", StepOK, "Created the bouncer "+s.bouncerName())
	}
	prov.LAPIURL, prov.Mode = lapi, mode

	// 5. connect
	s.setStep("connect", StepRunning, "")
	if _, err := s.m.Apply(prov, true); err != nil {
		s.fail("connect", "Saving the connection failed: "+err.Error(), "")
		return
	}
	if s.d.HandoffDir != "" {
		_ = RemoveProvisionFile(s.d.HandoffDir)
	}
	word := "Log only: nothing is blocked yet"
	if mode == ModeEnforce {
		word = "Enforce: bad addresses are blocked"
	}
	s.setStep("connect", StepOK, "Dunree uses CrowdSec at "+lapi+". "+word)

	// 6. test
	s.setStep("test", StepRunning, "")
	tctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	res := s.m.Test(tctx, nil, "")
	cancel()
	if !res.OK {
		s.fail("test", "Dunree saved the connection, but the test failed: "+res.Error, "Press Undo to remove it again, or try the setup once more.")
		return
	}
	s.setStep("test", StepOK, "CrowdSec accepted the key ("+strconv.FormatInt(res.LatencyMs, 10)+" ms)")
	s.mu.Lock()
	s.status.State, s.status.Finished = RunDone, time.Now()
	s.mu.Unlock()
	s.d.Log("CrowdSec setup finished, mode " + mode)
}

// localAPI asks CrowdSec where its Local API listens (default 127.0.0.1:8080)
func (s *Setup) localAPI(ctx context.Context) (url, hostport string) {
	url, hostport = DefaultLAPI, "127.0.0.1:8080"
	out, err := s.d.Runner.Run(ctx, nil, "cscli", "config", "show", "--key", "Config.API.Server.ListenURI")
	if err != nil {
		return
	}
	line := strings.TrimSpace(strings.SplitN(strings.TrimSpace(out), "\n", 2)[0])
	h, p, err := net.SplitHostPort(line)
	if err != nil {
		return
	}
	if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
		return
	}
	if ip := net.ParseIP(h); h == "" || (ip != nil && ip.IsUnspecified()) {
		h = "127.0.0.1"
	} else if ip == nil {
		return // a name is not trusted for an address that is also dialled: keep the default
	}
	hostport = net.JoinHostPort(h, p)
	return "http://" + hostport, hostport
}

func (s *Setup) waitLAPI(ctx context.Context, hostport string) bool {
	deadline := time.Now().Add(s.d.WaitFor)
	for {
		if s.d.LAPIUp(ctx, hostport) {
			return true
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(s.d.PollEvery):
		}
	}
}

func (s *Setup) bouncerNames(ctx context.Context) ([]string, error) {
	out, err := s.d.Runner.Run(ctx, nil, "cscli", "bouncers", "list", "-o", "json")
	if err != nil {
		return nil, err
	}
	out = strings.TrimSpace(out)
	if out == "" || out == "null" {
		return nil, nil
	}
	var list []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		return nil, errors.New("cscli printed a bouncer list in a format Dunree does not know")
	}
	names := make([]string, 0, len(list))
	for _, b := range list {
		names = append(names, b.Name)
	}
	return names, nil
}

// registerBouncer creates the bouncer (replacing an older one of the same name) and returns its key
func (s *Setup) registerBouncer(ctx context.Context) (string, error) {
	name := s.bouncerName()
	names, err := s.bouncerNames(ctx)
	if err != nil {
		return "", errors.New("Could not read the list of CrowdSec bouncers: " + err.Error())
	}
	for _, n := range names {
		if n == name {
			if _, err := s.d.Runner.Run(ctx, nil, "cscli", "bouncers", "delete", name); err != nil {
				return "", errors.New("A bouncer called " + name + " exists and could not be replaced: " + err.Error())
			}
		}
	}
	out, err := s.d.Runner.Run(ctx, nil, "cscli", "bouncers", "add", name, "-o", "raw")
	if err != nil {
		return "", errors.New("Creating the bouncer failed: " + err.Error())
	}
	key := ""
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			key = l // the key is the last non-empty line
		}
	}
	if err := ValidKey(key); err != nil {
		return "", errors.New("cscli did not print a usable key")
	}
	return key, nil
}

// undoCore switches CrowdSec off in Dunree, removes the stored key and deletes the bouncer at CrowdSec (when it can).
// The warning, when not empty, names what could not be undone.
func (s *Setup) undoCore(ctx context.Context) (warning string, err error) {
	cur := s.m.Settings()
	cur.Enabled = false
	if err := s.m.Set(SetInput{Settings: cur, ClearKey: true}); err != nil {
		return "", err
	}
	if s.d.GOOS == "linux" && s.d.Geteuid() == 0 && s.installed() {
		name := s.bouncerName()
		if names, nerr := s.bouncerNames(ctx); nerr == nil {
			for _, n := range names {
				if n == name {
					if _, derr := s.d.Runner.Run(ctx, nil, "cscli", "bouncers", "delete", name); derr != nil {
						warning = "Dunree is switched off, but the key " + name + " could not be removed from CrowdSec: " + derr.Error()
					}
				}
			}
		} else {
			warning = "Dunree is switched off, but the list of CrowdSec keys could not be read: " + nerr.Error()
		}
	} else {
		warning = "Dunree is switched off. The key " + s.bouncerName() + " is still registered in CrowdSec: remove it there with cscli bouncers delete " + s.bouncerName() + "."
	}
	return warning, nil
}

// Undo is the cheap way back: switch CrowdSec off in Dunree, remove the stored key and our bouncer. The package stays.
func (s *Setup) Undo(ctx context.Context) (warning string, err error) {
	if s.Status().State == RunRunning {
		return "", ErrSetupBusy
	}
	warning, err = s.undoCore(ctx)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.status = SetupStatus{State: RunIdle, Steps: []SetupStep{}}
	s.mu.Unlock()
	s.d.Log("CrowdSec setup undone")
	return warning, nil
}

// the heavy path: take CrowdSec off this server
var uninstallStepList = []SetupStep{
	{ID: "check", Label: "Check this server"},
	{ID: "undo", Label: "Switch CrowdSec off in Dunree"},
	{ID: "stop", Label: "Stop CrowdSec"},
	{ID: "remove", Label: "Remove the CrowdSec package"},
	{ID: "data", Label: "Remove CrowdSec's settings and data"},
}

// removeCommands are the commands of the remove step
func removeCommands(pm string, purge bool) [][]string {
	switch pm {
	case "apt":
		if purge {
			return [][]string{{"apt-get", "purge", "-y", "crowdsec"}}
		}
		return [][]string{{"apt-get", "remove", "-y", "crowdsec"}}
	case "dnf":
		return [][]string{{"dnf", "remove", "-y", "crowdsec"}}
	case "yum":
		return [][]string{{"yum", "remove", "-y", "crowdsec"}}
	}
	return nil
}

// the folders a purge deletes (a fixed list, never built from input)
var purgeDirs = []string{"/etc/crowdsec", "/var/lib/crowdsec"}

// StartUninstall removes the CrowdSec package from this server in the background. The caller has checked the
// confirmation text and the password. With purge the configuration and data are deleted too; without it they stay.
func (s *Setup) StartUninstall(purge bool) error {
	return s.begin("uninstall", "", purge, uninstallStepList, func(ctx context.Context) { s.runUninstall(ctx, purge) })
}

func (s *Setup) runUninstall(ctx context.Context, purge bool) {
	s.setStep("check", StepRunning, "")
	d := s.Detect(ctx)
	switch {
	case !d.Supported || !d.Root:
		s.fail("check", "Dunree is not running as the administrator (root) on a Linux server, so it may not remove software.", "Run the installer script on the server instead: sudo tools/install/install-crowdsec.sh --uninstall")
		return
	case d.PackageManager == "":
		s.fail("check", "This server's package manager is not one Dunree knows.", "Remove CrowdSec with your own package manager.")
		return
	case !d.Installed:
		s.fail("check", "CrowdSec is not installed on this server.", "")
		return
	}
	s.setStep("check", StepOK, "Linux, running as the administrator")

	s.setStep("undo", StepRunning, "")
	if w, err := s.undoCore(ctx); err != nil {
		s.fail("undo", "Could not switch CrowdSec off in Dunree: "+err.Error(), "Nothing was removed.")
		return
	} else if w != "" {
		s.setStep("undo", StepWarn, w)
	} else {
		s.setStep("undo", StepOK, "Dunree no longer uses CrowdSec; its key was removed")
	}

	s.setStep("stop", StepRunning, "")
	if _, err := s.d.Runner.Run(ctx, nil, "systemctl", "disable", "--now", "crowdsec"); err != nil {
		s.setStep("stop", StepWarn, "Could not stop the service ("+err.Error()+"); removing the package stops it anyway")
	} else {
		s.setStep("stop", StepOK, "")
	}

	s.setStep("remove", StepRunning, "")
	env := []string{}
	if d.PackageManager == "apt" {
		env = append(env, "DEBIAN_FRONTEND=noninteractive")
	}
	for _, c := range removeCommands(d.PackageManager, purge) {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		_, err := s.d.Runner.Run(rctx, env, c[0], c[1:]...)
		cancel()
		if err != nil {
			s.fail("remove", "Removing the package failed: "+err.Error(), "Remove it by hand with your package manager. Dunree itself no longer uses CrowdSec.")
			return
		}
	}
	if s.installed() {
		s.fail("remove", "The package manager finished, but CrowdSec is still on this server.", "Remove it by hand with your package manager.")
		return
	}
	s.setStep("remove", StepOK, "Removed with "+d.PackageManager)

	s.setStep("data", StepRunning, "")
	if !purge {
		s.setStep("data", StepSkipped, "Kept, as you chose: "+strings.Join(purgeDirs, " and "))
	} else {
		var errs []string
		for _, dir := range purgeDirs {
			if err := s.d.RemoveAll(dir); err != nil {
				errs = append(errs, dir+": "+err.Error())
			}
		}
		if len(errs) > 0 {
			s.setStep("data", StepWarn, "Could not remove everything: "+strings.Join(errs, "; "))
		} else {
			s.setStep("data", StepOK, "Removed "+strings.Join(purgeDirs, " and "))
		}
	}
	s.mu.Lock()
	s.status.State, s.status.Finished = RunDone, time.Now()
	s.mu.Unlock()
	s.d.Log("CrowdSec uninstalled, purge " + strconv.FormatBool(purge))
}
