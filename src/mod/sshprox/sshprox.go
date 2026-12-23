package sshprox

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheTractorHacker/dunree/mod/reverseproxy"
	"github.com/TheTractorHacker/dunree/mod/sshprox/wintty"
	"github.com/TheTractorHacker/dunree/mod/utils"
	"github.com/TheTractorHacker/dunree/mod/websocketproxy"
	"github.com/google/uuid"
)

/*
	SSH Proxy

	This is a tool to bind gotty into Dunree
	so that you can do something similar to
	online ssh terminal.

	On Windows, this uses wintty (pure Go implementation)
	instead of the gotty binary.
*/

type Manager struct {
	StartingPort int
	Instances    []*Instance

	// Known hosts file used by the wintty (Windows) backend to verify
	// remote SSH host keys. See wintty.Config.KnownHostsFile
	KnownHostsFile string

	mu sync.Mutex //guards Instances
}

type Instance struct {
	UUID         string
	ExecPath     string
	RemoteAddr   string
	RemotePort   int
	AssignedPort int
	Username     string
	conn         *reverseproxy.ReverseProxy //HTTP proxy
	tty          *exec.Cmd                  //SSH connection ported to web interface (Unix)
	winttyServer *wintty.Server             //WinTTY server (Windows)
	Parent       *Manager

	//Secret of this terminal session. The terminal helper only answers requests that carry it, and
	//only the authenticated admin proxy (HandleHttpByInstanceId) knows how to add it
	secret string
	//DialAddr is the checked IP address to connect to when it differs from RemoteAddr (the name the
	//admin typed, which stays in use for the host key record)
	DialAddr string
}

func NewSSHProxyManager() *Manager {
	return &Manager{
		StartingPort: 14810,
		Instances:    []*Instance{},
	}
}

func (m *Manager) HandleHttpByInstanceId(instanceId string, w http.ResponseWriter, r *http.Request) {
	targetInstance, err := m.GetInstanceById(instanceId)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}

	// Check if the instance is still running
	if UseWinTTY {
		if targetInstance.winttyServer == nil || !targetInstance.winttyServer.IsRunning() {
			http.Error(w, "Connection already closed", http.StatusInternalServerError)
			return
		}
	} else {
		if targetInstance.tty == nil {
			http.Error(w, "Connection already closed", http.StatusInternalServerError)
			return
		}
	}

	r.Header.Set("X-Forwarded-Host", r.Host)
	targetInstance.authorizeProxiedRequest(r)
	requestURL := r.URL.String()
	if r.Header["Upgrade"] != nil && strings.ToLower(r.Header["Upgrade"][0]) == "websocket" {
		//Handle WebSocket request. Forward the custom Upgrade header and rewrite origin
		r.Header.Set("Zr-Origin-Upgrade", "websocket")
		requestURL = strings.TrimPrefix(requestURL, "/")
		u, _ := url.Parse("ws://127.0.0.1:" + strconv.Itoa(targetInstance.AssignedPort) + "/" + requestURL)
		wspHandler := websocketproxy.NewProxy(u, websocketproxy.Options{
			SkipTLSValidation: false,
			SkipOriginCheck:   false,
			Logger:            nil,
		})
		wspHandler.ServeHTTP(w, r)
		return
	}

	targetInstance.conn.ProxyHTTP(w, r)
}

// authorizeProxiedRequest prepares an already authenticated admin request for the terminal helper:
// the admin's own cookies and credentials stay here, the helper only gets the session secret
func (i *Instance) authorizeProxiedRequest(r *http.Request) {
	r.Header.Del("Cookie")
	r.Header.Del("Authorization")
	if i.secret == "" {
		return
	}
	if UseWinTTY {
		r.AddCookie(&http.Cookie{Name: terminalCookie, Value: i.secret})
	} else {
		r.SetBasicAuth(gottyUser, i.secret)
	}
}

func (m *Manager) GetInstanceById(instanceId string) (*Instance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, instance := range m.Instances {
		if instance.UUID == instanceId {
			return instance, nil
		}
	}
	return nil, fmt.Errorf("instance not found: %s", instanceId)
}

func (m *Manager) NewSSHProxy(binaryRoot string) (*Instance, error) {
	// On Windows, use wintty
	if UseWinTTY {
		return m.newWinTTYProxy()
	}

	// On other platforms, use gotty binary
	return m.newGottyProxy(binaryRoot)
}

// Seconds a new terminal waits for its browser before it is closed again
const connectTimeoutSeconds = 60

// Name of the cookie that carries the session secret from the admin proxy to the built-in terminal
const terminalCookie = wintty.TokenCookie

func newSessionSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (m *Manager) add(i *Instance) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Instances = append(m.Instances, i)
}

// Close ends every terminal session, so no helper process is left behind when Dunree stops
func (m *Manager) Close() {
	m.mu.Lock()
	all := append([]*Instance{}, m.Instances...)
	m.mu.Unlock()
	for _, i := range all {
		i.Destroy()
	}
}

// newWinTTYProxy creates a new SSH proxy instance using wintty (Windows)
func (m *Manager) newWinTTYProxy() (*Instance, error) {
	thisInstance := Instance{
		UUID:         uuid.New().String(),
		ExecPath:     "", // Not used for wintty
		AssignedPort: -1,
		Parent:       m,
	}

	log.Printf("[sshprox] newWinTTYProxy: created instance %s", thisInstance.UUID)
	m.add(&thisInstance)
	return &thisInstance, nil
}

// newGottyProxy creates a new SSH proxy instance using gotty binary (Unix)
func (m *Manager) newGottyProxy(binaryRoot string) (*Instance, error) {
	//Check if the binary exists in system/gotty/
	binary := "gotty_" + runtime.GOOS + "_" + runtime.GOARCH

	if runtime.GOOS == "windows" {
		binary = binary + ".exe"
	}

	//Extract it from embedfs if not exists locally
	execPath := filepath.Join(binaryRoot, binary)

	//Create the storage folder structure
	os.MkdirAll(filepath.Dir(execPath), 0700)

	//Create config file if not exists
	if !utils.FileExists(filepath.Join(filepath.Dir(execPath), ".gotty")) {
		configFile, _ := gotty.ReadFile("gotty/.gotty")
		os.WriteFile(filepath.Join(filepath.Dir(execPath), ".gotty"), configFile, 0600)
	}

	//Create web.ssh binary if not exists
	if !utils.FileExists(execPath) {
		//Try to extract it from embedded fs
		executable, err := gotty.ReadFile("gotty/" + binary)
		if err != nil {
			//Binary not found in embedded
			return nil, errors.New("platform not supported")
		}

		//Extract to target location
		err = os.WriteFile(execPath, executable, 0700)
		if err != nil {
			//Binary not found in embedded
			log.Println("Extract web.ssh failed: " + err.Error())
			return nil, errors.New("web.ssh sub-program extract failed")
		}
	}

	//Convert the binary path to realpath
	realpath, err := filepath.Abs(execPath)
	if err != nil {
		return nil, err
	}

	thisInstance := Instance{
		UUID:         uuid.New().String(),
		ExecPath:     realpath,
		AssignedPort: -1,
		Parent:       m,
	}

	m.add(&thisInstance)

	return &thisInstance, nil
}

// Create a new Connection to target address
func (i *Instance) CreateNewConnection(listenPort int, username string, remoteIpAddr string, remotePort int) error {
	//Trim the space in the username and remote address
	username = strings.TrimSpace(username)
	remoteIpAddr = strings.TrimSpace(remoteIpAddr)

	//Validate the username and remote address
	err := ValidateUsernameAndRemoteAddr(username, remoteIpAddr)
	if err != nil {
		return err
	}

	// Store common info
	i.AssignedPort = listenPort
	i.RemoteAddr = remoteIpAddr
	i.RemotePort = remotePort
	i.Username = username

	i.secret, err = newSessionSecret()
	if err != nil {
		return err
	}

	log.Printf("[sshprox] CreateNewConnection: uuid=%s port=%d target=%s@%s:%d", i.UUID, listenPort, username, remoteIpAddr, remotePort)

	// Use wintty on Windows, gotty on other platforms
	if UseWinTTY {
		return i.createWinTTYConnection(listenPort, username, remoteIpAddr, remotePort)
	}
	return i.createGottyConnection(listenPort, username, remoteIpAddr, remotePort)
}

// createWinTTYConnection creates a connection using wintty (Windows)
func (i *Instance) createWinTTYConnection(listenPort int, username string, remoteIpAddr string, remotePort int) error {
	// Create wintty configuration
	config := wintty.Config{
		RemoteAddr: remoteIpAddr,
		RemotePort: remotePort,
		Username:   username,
		DialAddr:   i.DialAddr,
		Token:      i.secret,

		ConnectTimeout: connectTimeoutSeconds * time.Second,
	}
	if i.Parent != nil {
		config.KnownHostsFile = i.Parent.KnownHostsFile
	}

	// Create and start wintty server
	server := wintty.NewServer(config, listenPort)
	server.OnClose = func() {
		i.Destroy()
	}

	if err := server.Start(); err != nil {
		return fmt.Errorf("failed to start wintty server: %v", err)
	}

	i.winttyServer = server

	// Create a new proxy agent for this root
	path, err := url.Parse("http://127.0.0.1:" + strconv.Itoa(listenPort))
	if err != nil {
		server.Stop()
		return err
	}

	// Create new proxy objects to the proxy
	proxy := reverseproxy.NewReverseProxy(path)
	i.conn = proxy

	return nil
}

// sshCommandArgs is the command gotty runs: ssh with its own argument list, no
// shell in between, and "--" before the target so that nothing in it can be read
// as an ssh option.
func sshCommandArgs(connAddr string, remotePort int, hostName string, dialAddr string) []string {
	args := []string{"ssh", "-t", "-p", strconv.Itoa(remotePort)}
	if dialAddr != "" && dialAddr != hostName {
		//Connect to the checked address, but keep the host key on record under the typed name
		alias := hostName
		if remotePort != 22 {
			alias = "[" + hostName + "]:" + strconv.Itoa(remotePort)
		}
		args = append(args, "-o", "HostName="+dialAddr, "-o", "HostKeyAlias="+alias)
	}
	return append(args, "--", connAddr)
}

// User name of the basic auth between the admin proxy and the gotty helper
const gottyUser = "dunree"

// gottyCommandArgs is the gotty command line. The helper listens on loopback only, takes one browser
// and gives up when none connects
func gottyCommandArgs(listenPort int, configPath string, title string, command []string) []string {
	return append([]string{"--address", "127.0.0.1", "-w", "-p", strconv.Itoa(listenPort), "--once",
		"--timeout", strconv.Itoa(connectTimeoutSeconds), "--config", configPath, "--title-format", title}, command...)
}

// gottyEnv hands the session secret to gotty in its environment, which (unlike the command line) other
// local users cannot read. GOTTY_ variables inherited from Dunree's own environment are dropped
func gottyEnv(base []string, secret string) []string {
	env := []string{}
	for _, v := range base {
		if !strings.HasPrefix(v, "GOTTY_") {
			env = append(env, v)
		}
	}
	return append(env, "TERM=xterm", "GOTTY_CREDENTIAL="+gottyUser+":"+secret)
}

// createGottyConnection creates a connection using gotty binary (Unix)
func (i *Instance) createGottyConnection(listenPort int, username string, remoteIpAddr string, remotePort int) error {
	//Create a gotty instance
	connAddr := remoteIpAddr
	if username != "" {
		connAddr = username + "@" + remoteIpAddr
	}

	configPath := filepath.Join(filepath.Dir(i.ExecPath), ".gotty")
	title := username + "@" + remoteIpAddr
	if remotePort != 22 {
		title = title + ":" + strconv.Itoa(remotePort)
	}

	gottyArgs := gottyCommandArgs(listenPort, configPath, title, sshCommandArgs(connAddr, remotePort, remoteIpAddr, i.DialAddr))
	cmd := exec.Command(i.ExecPath, gottyArgs...)
	cmd.Dir = filepath.Dir(i.ExecPath)
	cmd.Env = gottyEnv(os.Environ(), i.secret)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		i.Destroy()
		return fmt.Errorf("failed to start the web terminal: %v", err)
	}
	i.tty = cmd
	go func() {
		cmd.Wait()
		i.Destroy()
	}()

	//Create a new proxy agent for this root
	path, err := url.Parse("http://127.0.0.1:" + strconv.Itoa(listenPort))
	if err != nil {
		return err
	}

	//Create new proxy objects to the proxy
	proxy := reverseproxy.NewReverseProxy(path)

	i.conn = proxy
	return nil
}

func (i *Instance) Destroy() {
	log.Printf("[sshprox] Destroy: uuid=%s port=%d", i.UUID, i.AssignedPort)

	// Stop wintty server if running (Windows)
	if i.winttyServer != nil {
		log.Printf("[sshprox] Destroy: stopping wintty server for uuid=%s", i.UUID)
		i.winttyServer.Stop()
		i.winttyServer = nil
	}

	//End the gotty process (Unix). Killing one that already exited does nothing
	if i.tty != nil && i.tty.Process != nil {
		i.tty.Process.Kill()
	}

	i.Parent.mu.Lock()
	defer i.Parent.mu.Unlock()

	// Remove the instance from the Manager's Instances list
	for idx, inst := range i.Parent.Instances {
		if inst == i {
			log.Printf("[sshprox] Destroy: removing instance %s from list (index %d)", i.UUID, idx)
			// Remove the instance from the slice by swapping it with the last instance and slicing the slice
			i.Parent.Instances[len(i.Parent.Instances)-1], i.Parent.Instances[idx] = i.Parent.Instances[idx], i.Parent.Instances[len(i.Parent.Instances)-1]
			i.Parent.Instances = i.Parent.Instances[:len(i.Parent.Instances)-1]
			break
		}
	}
	log.Printf("[sshprox] Destroy: done, remaining instances: %d", len(i.Parent.Instances))
}
