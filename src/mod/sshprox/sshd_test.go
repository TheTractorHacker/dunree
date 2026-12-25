//go:build !windows

package sshprox

import (
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The terminal against a real OpenSSH server: a throw-away sshd run by the test user on a loopback
// port with its own keys and configuration. The system's server and ~/.ssh are not touched. Passwords
// need root, so it signs in with a key.
func TestTerminalAgainstOpenSSHServer(t *testing.T) {
	const sshd = "/usr/sbin/sshd"
	if _, err := os.Stat(sshd); err != nil {
		t.Skip("no sshd on this machine")
	}
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	hostKey, hostPrivate := newSigner(t)
	userKey, userPrivate := newSigner(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	config := write("sshd_config", strings.Join([]string{
		"ListenAddress 127.0.0.1",
		"Port " + strconv.Itoa(port),
		"HostKey " + write("host_key", pemKey(t, hostPrivate, "")),
		"AuthorizedKeysFile " + write("authorized_keys", string(ssh.MarshalAuthorizedKey(userKey.PublicKey()))),
		"PidFile " + filepath.Join(dir, "sshd.pid"),
		"StrictModes no",
		"UsePAM no",
		"PasswordAuthentication no",
		"KbdInteractiveAuthentication no",
	}, "\n")+"\n")
	logFile := filepath.Join(dir, "sshd.log")
	cmd := exec.Command(sshd, "-D", "-f", config, "-E", logFile)
	if err := cmd.Start(); err != nil {
		t.Skip("cannot start sshd:", err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	up := false
	for i := 0; i < 100 && !up; i++ {
		up = IsSSHConnectable("127.0.0.1", port)
		time.Sleep(50 * time.Millisecond)
	}
	if !up {
		log, _ := os.ReadFile(logFile)
		t.Skipf("sshd did not start: %s", log)
	}

	m := testManager(t)
	a := startAdmin(t, m)
	b := a.open(t, Target{Username: me.Username, Host: "127.0.0.1", Port: port})
	b.expect("target")
	b.send(clientMessage{Type: "start", Cols: 91, Rows: 27, Key: pemKey(t, userPrivate, "")})
	q := b.expect("hostkey")
	if q.Fingerprint != ssh.FingerprintSHA256(hostKey.PublicKey()) {
		t.Errorf("fingerprint %q", q.Fingerprint)
	}
	b.send(clientMessage{Type: "hostkey", Accept: true})
	if msg := b.next(); msg.Type != "ready" {
		log, _ := os.ReadFile(logFile)
		t.Fatalf("got %+v\n%s", msg, log)
	}
	b.keys("stty size; echo term=$TERM; echo mark-$((6*7))\n")
	b.until("mark-42")
	b.until("27 91")
	b.until("term=xterm-256color")
	b.send(clientMessage{Type: "resize", Cols: 132, Rows: 50})
	b.keys("sleep 1; stty size\n")
	b.until("50 132")
	b.keys("exit\n")
	b.end(endClosed)

	//a second connection finds the key on record
	b = a.open(t, Target{Username: me.Username, Host: "127.0.0.1", Port: port})
	b.expect("target")
	b.send(clientMessage{Type: "start", Key: pemKey(t, userPrivate, "")})
	b.expect("ready")
}
