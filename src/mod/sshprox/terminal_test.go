package sshprox

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

func newSigner(t *testing.T) (ssh.Signer, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, priv
}

// fakeSSH is an in-process SSH server whose shell echoes what it gets
type fakeSSH struct {
	addr      string
	port      int
	passwords atomic.Int32 //credentials offered
	sizes     chan [2]uint32
	open      atomic.Int32 //shells running
}

func startSSH(t *testing.T, hostKey ssh.Signer, configure func(*ssh.ServerConfig, *fakeSSH)) *fakeSSH {
	t.Helper()
	f := &fakeSSH{sizes: make(chan [2]uint32, 16)}
	cfg := &ssh.ServerConfig{}
	if configure != nil {
		configure(cfg, f)
	} else {
		cfg.PasswordCallback = func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			f.passwords.Add(1)
			if string(p) == "secret" {
				return nil, nil
			}
			return nil, errors.New("no")
		}
	}
	cfg.AddHostKey(hostKey)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f.addr, f.port = "127.0.0.1", ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c, cfg)
		}
	}()
	return f
}

func (f *fakeSSH) serve(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, requests, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range requests {
				switch r.Type {
				case "pty-req":
					var p struct {
						Term       string
						Cols, Rows uint32
						W, H       uint32
						Modes      string
					}
					ssh.Unmarshal(r.Payload, &p)
					f.sizes <- [2]uint32{p.Cols, p.Rows}
					r.Reply(true, nil)
				case "window-change":
					var p struct{ Cols, Rows, W, H uint32 }
					ssh.Unmarshal(r.Payload, &p)
					f.sizes <- [2]uint32{p.Cols, p.Rows}
				case "shell":
					r.Reply(true, nil)
					f.open.Add(1)
					go func() {
						defer f.open.Add(-1)
						io.WriteString(ch, "welcome\r\n")
						buf := make([]byte, 1024)
						for {
							n, err := ch.Read(buf)
							if err != nil || strings.Contains(string(buf[:n]), "exit") {
								ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{0}))
								ch.Close()
								return
							}
							ch.Write(append([]byte("echo:"), buf[:n]...))
						}
					}()
				default:
					r.Reply(false, nil)
				}
			}
		}()
	}
}

// admin is the admin interface in front of a Manager
type admin struct {
	m       *Manager
	url     string
	allowed atomic.Bool
}

func startAdmin(t *testing.T, m *Manager) *admin {
	a := &admin{m: m}
	a.allowed.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.ServeTerminal(w, r, r.URL.Query().Get("id"), Access{
			Owner:        r.URL.Query().Get("user"),
			OriginOK:     func(r *http.Request) bool { return r.Header.Get("Origin") == "http://admin.test" },
			StillAllowed: a.allowed.Load,
		})
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(m.Close)
	a.url = "ws" + strings.TrimPrefix(srv.URL, "http")
	return a
}

func testManager(t *testing.T) *Manager {
	m := NewSSHProxyManager()
	m.KnownHostsFile = filepath.Join(t.TempDir(), "conf", "webssh_known_hosts")
	m.CheckEvery = 20 * time.Millisecond
	return m
}

type browser struct {
	t      *testing.T
	ws     *websocket.Conn
	output bytes.Buffer
}

func (a *admin) dial(t *testing.T, id, user, origin string) (*browser, *http.Response, error) {
	h := http.Header{}
	if origin != "" {
		h.Set("Origin", origin)
	}
	ws, resp, err := websocket.DefaultDialer.Dial(a.url+"/?id="+id+"&user="+user, h)
	if err != nil {
		return nil, resp, err
	}
	t.Cleanup(func() { ws.Close() })
	return &browser{t: t, ws: ws}, resp, nil
}

func (a *admin) open(t *testing.T, target Target) *browser {
	t.Helper()
	id, err := a.m.NewTicket("alice", target)
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := a.dial(t, id, "alice", "http://admin.test")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (b *browser) send(v any) {
	b.t.Helper()
	if err := b.ws.WriteJSON(v); err != nil {
		b.t.Fatal(err)
	}
}

// next returns the next control message, collecting terminal output on the way
func (b *browser) next() serverMessage {
	b.t.Helper()
	b.ws.SetReadDeadline(time.Now().Add(20 * time.Second))
	for {
		kind, data, err := b.ws.ReadMessage()
		if err != nil {
			b.t.Fatalf("read: %v (output %q)", err, b.output.String())
		}
		if kind == websocket.BinaryMessage {
			b.output.Write(data)
			continue
		}
		var m serverMessage
		if err := json.Unmarshal(data, &m); err != nil {
			b.t.Fatal(err)
		}
		return m
	}
}

func (b *browser) expect(kind string) serverMessage {
	b.t.Helper()
	m := b.next()
	if m.Type != kind {
		b.t.Fatalf("got %+v, want %s", m, kind)
	}
	return m
}

func (b *browser) end(code string) serverMessage {
	b.t.Helper()
	m := b.expect("end")
	if m.Code != code {
		b.t.Fatalf("ended with %q (%s), want %q", m.Code, m.Detail, code)
	}
	return m
}

func (b *browser) until(text string) {
	b.t.Helper()
	b.ws.SetReadDeadline(time.Now().Add(20 * time.Second))
	for !strings.Contains(b.output.String(), text) {
		kind, data, err := b.ws.ReadMessage()
		if err != nil {
			b.t.Fatalf("waiting for %q: %v (output %q)", text, err, b.output.String())
		}
		if kind == websocket.BinaryMessage {
			b.output.Write(data)
		}
	}
}

func (b *browser) keys(s string) {
	b.t.Helper()
	if err := b.ws.WriteMessage(websocket.BinaryMessage, []byte(s)); err != nil {
		b.t.Fatal(err)
	}
}

// signIn answers the questions of a first connection with a password
func (b *browser) signIn(password string) {
	b.t.Helper()
	b.expect("target")
	b.send(clientMessage{Type: "start", Cols: 100, Rows: 30})
	m := b.next()
	if m.Type == "hostkey" {
		b.send(clientMessage{Type: "hostkey", Accept: true})
		m = b.next()
	}
	if m.Type != "prompt" {
		b.t.Fatalf("got %+v, want the password question", m)
	}
	b.send(clientMessage{Type: "answers", Answers: []string{password}})
}

func target(f *fakeSSH) Target { return Target{Username: "bob", Host: f.addr, Port: f.port} }

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for " + what)
}

func TestTerminalSignsInTypesResizesAndEnds(t *testing.T) {
	host, _ := newSigner(t)
	f := startSSH(t, host, nil)
	m := testManager(t)
	a := startAdmin(t, m)

	b := a.open(t, target(f))
	b.expect("target")
	b.send(clientMessage{Type: "start", Cols: 100, Rows: 30})
	q := b.expect("hostkey")
	if q.Fingerprint != ssh.FingerprintSHA256(host.PublicKey()) {
		t.Errorf("fingerprint %q", q.Fingerprint)
	}
	if f.passwords.Load() != 0 {
		t.Fatal("a credential was offered before the host key was accepted")
	}
	b.send(clientMessage{Type: "hostkey", Accept: true})
	b.expect("prompt")
	b.send(clientMessage{Type: "answers", Answers: []string{"secret"}})
	b.expect("ready")
	b.until("welcome")
	if got := <-f.sizes; got != [2]uint32{100, 30} {
		t.Errorf("first size %v", got)
	}
	b.send(clientMessage{Type: "resize", Cols: 120, Rows: 40})
	if got := <-f.sizes; got != [2]uint32{120, 40} {
		t.Errorf("new size %v", got)
	}
	b.keys("hello")
	b.until("echo:hello")
	b.keys("exit")
	b.end(endClosed)
	waitFor(t, "the session to be forgotten", func() bool { return m.Sessions() == 0 })

	if info, err := os.Stat(m.KnownHostsFile); err != nil || info.Size() == 0 {
		t.Fatalf("the host key was not recorded: %v", err)
	}
	//the second time the key is not asked about
	b = a.open(t, target(f))
	b.expect("target")
	b.send(clientMessage{Type: "start"})
	b.expect("prompt")
}

func TestChangedOrRefusedHostKeyGetsNoCredential(t *testing.T) {
	host, _ := newSigner(t)
	f := startSSH(t, host, nil)
	m := testManager(t)
	a := startAdmin(t, m)

	b := a.open(t, target(f))
	b.expect("target")
	b.send(clientMessage{Type: "start"})
	b.expect("hostkey")
	b.send(clientMessage{Type: "hostkey", Accept: false})
	b.end(endHostRefused)

	b = a.open(t, target(f))
	b.signIn("secret")
	b.expect("ready")
	b.ws.Close()
	before := f.passwords.Load()

	//another server at the same address: same key type, then a different type
	other, _ := newSigner(t)
	g := startSSH(t, other, nil)
	data, _ := os.ReadFile(m.KnownHostsFile)
	moved := strings.ReplaceAll(string(data), ":"+strconv.Itoa(f.port), ":"+strconv.Itoa(g.port))
	if err := os.WriteFile(m.KnownHostsFile, []byte(moved), 0600); err != nil {
		t.Fatal(err)
	}
	b = a.open(t, target(g))
	b.expect("target")
	b.send(clientMessage{Type: "start"})
	end := b.end(endHostChanged)
	if !strings.Contains(end.Detail, m.KnownHostsFile) {
		t.Errorf("the message does not name the file: %q", end.Detail)
	}
	if g.passwords.Load() != 0 || f.passwords.Load() != before {
		t.Error("a password was sent to a server whose key changed")
	}
}

func TestWrongPasswordIsRefused(t *testing.T) {
	host, _ := newSigner(t)
	f := startSSH(t, host, nil)
	b := startAdmin(t, testManager(t)).open(t, target(f))
	b.signIn("wrong")
	for i := 0; i < 2; i++ {
		b.expect("prompt")
		b.send(clientMessage{Type: "answers", Answers: []string{"wrong"}})
	}
	b.end(endAuth)
}

// The two other ways a server says no: it hangs up after too many tries, or it offers "keyboard-interactive" and
// refuses it without asking anything (OpenSSH without PAM). Both are a refused sign-in, not an unknown error.
func TestOtherWaysOfRefusingASignIn(t *testing.T) {
	for name, configure := range map[string]func(*ssh.ServerConfig, *fakeSSH){
		"too many tries": func(cfg *ssh.ServerConfig, _ *fakeSSH) {
			cfg.MaxAuthTries = 1
			cfg.PasswordCallback = refusePassword
		},
		"no question": func(cfg *ssh.ServerConfig, _ *fakeSSH) {
			cfg.PasswordCallback = refusePassword
			cfg.KeyboardInteractiveCallback = func(ssh.ConnMetadata, ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
				return nil, errors.New("no")
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			host, _ := newSigner(t)
			f := startSSH(t, host, configure)
			b := startAdmin(t, testManager(t)).open(t, target(f))
			b.signIn("wrong")
			end := b.next()
			for end.Type == "prompt" { //how often it asks again depends on the server
				b.send(clientMessage{Type: "answers", Answers: []string{"wrong"}})
				end = b.next()
			}
			if end.Type != "end" || end.Code != endAuth || end.Detail != "" {
				t.Errorf("got %+v, want a refused sign-in without library wording", end)
			}
		})
	}
}

func refusePassword(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, errors.New("no") }

func TestServerQuestionsReachTheBrowser(t *testing.T) {
	host, _ := newSigner(t)
	f := startSSH(t, host, func(cfg *ssh.ServerConfig, _ *fakeSSH) {
		cfg.KeyboardInteractiveCallback = func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := ask("", "Two steps", []string{"Password: ", "Code: "}, []bool{false, true})
			if err != nil || len(answers) != 2 || answers[0] != "secret" || answers[1] != "123456" {
				return nil, errors.New("no")
			}
			return nil, nil
		}
	})
	b := startAdmin(t, testManager(t)).open(t, target(f))
	b.expect("target")
	b.send(clientMessage{Type: "start"})
	b.expect("hostkey")
	b.send(clientMessage{Type: "hostkey", Accept: true})
	q := b.expect("prompt")
	if len(q.Prompts) != 2 || q.Prompts[0].Echo || !q.Prompts[1].Echo || q.Text != "Two steps" {
		t.Fatalf("question %+v", q)
	}
	b.send(clientMessage{Type: "answers", Answers: []string{"secret", "123456"}})
	b.expect("ready")
}

func pemKey(t *testing.T, key ed25519.PrivateKey, passphrase string) string {
	t.Helper()
	var block *pem.Block
	var err error
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, "", []byte(passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(key, "")
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func TestKeyFileSignIn(t *testing.T) {
	host, _ := newSigner(t)
	user, private := newSigner(t)
	f := startSSH(t, host, func(cfg *ssh.ServerConfig, _ *fakeSSH) {
		cfg.PublicKeyCallback = func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(k.Marshal(), user.PublicKey().Marshal()) {
				return nil, nil
			}
			return nil, errors.New("no")
		}
	})
	a := startAdmin(t, testManager(t))
	for _, passphrase := range []string{"", "open sesame"} {
		b := a.open(t, target(f))
		b.expect("target")
		b.send(clientMessage{Type: "start", Key: pemKey(t, private, passphrase), Passphrase: passphrase})
		if m := b.next(); m.Type == "hostkey" {
			b.send(clientMessage{Type: "hostkey", Accept: true})
			b.expect("ready")
		} else if m.Type != "ready" {
			t.Fatalf("got %+v", m)
		}
	}
	b := a.open(t, target(f))
	b.expect("target")
	b.send(clientMessage{Type: "start", Key: pemKey(t, private, "x"), Passphrase: "wrong"})
	b.end(endBadKey)
}

func TestSigningOutEndsTheTerminal(t *testing.T) {
	host, _ := newSigner(t)
	f := startSSH(t, host, nil)
	a := startAdmin(t, testManager(t))
	b := a.open(t, target(f))
	b.signIn("secret")
	b.expect("ready")
	a.allowed.Store(false)
	b.end(endSignedOut)
	waitFor(t, "the SSH session to end", func() bool { return f.open.Load() == 0 })
}

func TestClosingTheSocketOrTheProgramEndsTheSSHSession(t *testing.T) {
	host, _ := newSigner(t)
	f := startSSH(t, host, nil)
	m := testManager(t)
	a := startAdmin(t, m)
	b := a.open(t, target(f))
	b.signIn("secret")
	b.expect("ready")
	b.ws.Close()
	waitFor(t, "the SSH session to end", func() bool { return f.open.Load() == 0 && m.Sessions() == 0 })

	b = a.open(t, target(f))
	b.expect("target")
	b.send(clientMessage{Type: "start"})
	b.expect("prompt") //ends while a question is open
	m.Close()
	b.expect("end")
	waitFor(t, "no session", func() bool { return m.Sessions() == 0 })
	if _, err := m.NewTicket("alice", target(f)); err == nil {
		t.Error("a ticket was made after Close")
	}
}

func TestIdleTerminalIsClosed(t *testing.T) {
	host, _ := newSigner(t)
	f := startSSH(t, host, nil)
	m := testManager(t)
	m.IdleTimeout = 500 * time.Millisecond
	b := startAdmin(t, m).open(t, target(f))
	b.signIn("secret")
	b.expect("ready")
	b.end(endIdle)
}

func TestTicketWorksOnceForItsOwnerFromTheAdminPageOnly(t *testing.T) {
	m := testManager(t)
	a := startAdmin(t, m)
	id, err := m.NewTicket("alice", Target{Username: "bob", Host: "192.0.2.1", Port: 22})
	if err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{"", "http://evil.test", "null"} {
		if _, resp, err := a.dial(t, id, "alice", origin); err == nil || resp.StatusCode != http.StatusForbidden {
			t.Errorf("origin %q was not refused", origin)
		}
	}
	//another account cannot use it, and does not use it up
	b, _, err := a.dial(t, id, "mallory", "http://admin.test")
	if err != nil {
		t.Fatal(err)
	}
	b.end(endLink)
	b, _, err = a.dial(t, id, "alice", "http://admin.test")
	if err != nil {
		t.Fatal(err)
	}
	b.expect("target")
	again, _, err := a.dial(t, id, "alice", "http://admin.test")
	if err != nil {
		t.Fatal(err)
	}
	again.end(endLink)
}

func TestLimitAndUnopenedTickets(t *testing.T) {
	m := testManager(t)
	m.MaxSessions = 2
	m.OpenTimeout = 100 * time.Millisecond
	tg := Target{Username: "bob", Host: "192.0.2.1", Port: 22}
	for i := 0; i < 2; i++ {
		if _, err := m.NewTicket("alice", tg); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.NewTicket("alice", tg); !errors.Is(err, ErrTooMany) {
		t.Fatalf("third terminal: %v", err)
	}
	waitFor(t, "unopened tickets to expire", func() bool { return m.Sessions() == 0 })
	if _, err := m.NewTicket("alice", Target{Username: "bob", Host: "x", Port: 70000}); err == nil {
		t.Error("port 70000 accepted")
	}
}
