package sshprox

import (
	"errors"
	"net"
	"net/url"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/TheTractorHacker/dunree/mod/destguard"
)

// Rewrite url based on proxy root (default site)
func RewriteURL(rooturl string, requestURL string) (*url.URL, error) {
	rewrittenURL := strings.TrimPrefix(requestURL, rooturl)
	return url.Parse(rewrittenURL)
}

// Check if the current platform support web.ssh function
func IsWebSSHSupported() bool {
	// Windows uses wintty (pure Go implementation), always supported
	if UseWinTTY {
		return true
	}

	//Check if the binary exists in system/gotty/
	binary := "gotty_" + runtime.GOOS + "_" + runtime.GOARCH

	if runtime.GOOS == "windows" {
		binary = binary + ".exe"
	}

	//Check if the target gotty terminal exists
	f, err := gotty.Open("gotty/" + binary)
	if err != nil {
		return false
	}

	f.Close()
	return true
}

// GetNextPort returns a free loopback port picked by the operating system, never one that a
// running session already holds. StartingPort is the fallback when the system cannot be asked.
func (m *Manager) GetNextPort() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	occupiedPort := make(map[int]bool)
	for _, instance := range m.Instances {
		occupiedPort[instance.AssignedPort] = true
	}
	for i := 0; i < 20; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			break
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		if !occupiedPort[port] {
			return port
		}
	}
	nextPort := m.StartingPort
	for occupiedPort[nextPort] {
		nextPort++
	}
	return nextPort
}

// Check if a given domain and port is a valid ssh server
func IsSSHConnectable(ipOrDomain string, port int) bool {
	timeout := time.Second * 3
	conn, err := destguard.DialTimeout("tcp", net.JoinHostPort(ipOrDomain, strconv.Itoa(port)), timeout)
	if err != nil {
		return false
	}
	defer conn.Close()

	// Send an SSH version identification string to the server to check if it's SSH
	_, err = conn.Write([]byte("SSH-2.0-Go\r\n"))
	if err != nil {
		return false
	}

	// Wait for a response from the server
	buf := make([]byte, 1024)
	_, err = conn.Read(buf)
	if err != nil {
		return false
	}

	// Check if the response starts with "SSH-2.0"
	return strings.HasPrefix(string(buf), "SSH-2.0")
}

// rejectOptionLike refuses a value that ssh could read as an option or that holds
// whitespace or control characters
func rejectOptionLike(what string, v string) error {
	if strings.HasPrefix(v, "-") {
		return errors.New("invalid " + what + ", it must not start with a dash")
	}
	for _, r := range v {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("invalid " + what + ", spaces and control characters are not allowed")
		}
	}
	return nil
}

// Validate the username and remote address to prevent injection
func ValidateUsernameAndRemoteAddr(username string, remoteIpAddr string) error {
	// A name or host that starts with "-" would be read by ssh as an option
	// ("-F file", "-oProxyCommand=..."), whitespace and control characters split or
	// end the argument. Both are refused before the character check below.
	if err := rejectOptionLike("username", username); err != nil {
		return err
	}
	if err := rejectOptionLike("remote address", remoteIpAddr); err != nil {
		return err
	}

	// Validate and sanitize the username to prevent ssh injection
	validUsername := regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	if !validUsername.MatchString(username) {
		return errors.New("invalid username, only alphanumeric characters, dots, underscores and dashes are allowed")
	}

	//Check if the remoteIpAddr is a valid ipv4 or ipv6 address
	if net.ParseIP(remoteIpAddr) != nil {
		//A valid IP address do not need further validation
		return nil
	}

	// Validate and sanitize the remote domain to prevent injection
	validRemoteAddr := regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	if !validRemoteAddr.MatchString(remoteIpAddr) {
		return errors.New("invalid remote address, only alphanumeric characters, dots, underscores and dashes are allowed")
	}

	return nil
}

// Check if the given ip or domain is this machine, or resolves to it
func IsLoopbackIPOrDomain(ipOrDomain string) bool {
	ipOrDomain = strings.TrimSpace(ipOrDomain)
	if strings.EqualFold(ipOrDomain, "localhost") {
		return true
	}

	ips, err := net.LookupIP(ipOrDomain)
	if err != nil {
		return false
	}

	local := localInterfaceIPs()
	for _, ip := range ips {
		if isThisMachine(ip, local) {
			return true
		}
	}

	return false
}

// isThisMachine reports whether a connection to ip ends up on this host: loopback, the unspecified
// address (0.0.0.0, ::, and the rest of 0.0.0.0/8) or one of the addresses of its own interfaces
func isThisMachine(ip net.IP, local []net.IP) bool {
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	if v4 := ip.To4(); v4 != nil && v4[0] == 0 {
		return true
	}
	for _, l := range local {
		if l.Equal(ip) {
			return true
		}
	}
	return false
}

func localInterfaceIPs() []net.IP {
	ips := []net.IP{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ips
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			ips = append(ips, n.IP)
		}
	}
	return ips
}

// ErrLocalTarget is returned for a web terminal target that is this machine while that is not allowed
var ErrLocalTarget = errors.New("loopback web ssh connection is not enabled on this host")

// PinRemoteTarget resolves host once and returns the address the terminal has to connect to, so
// that the address that was checked is the address that is used. Every address the name resolves to
// must be somewhere else than this machine. An empty result without error means the name does not
// resolve.
func PinRemoteTarget(host string, port int) (string, error) {
	host = strings.TrimSpace(host)
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return "", ErrLocalTarget
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return "", nil
	}
	local := localInterfaceIPs()
	for _, ip := range ips {
		if isThisMachine(ip, local) {
			return "", ErrLocalTarget
		}
	}
	for _, ip := range ips {
		if len(ips) == 1 || IsSSHConnectable(ip.String(), port) {
			return ip.String(), nil
		}
	}
	return ips[0].String(), nil
}
