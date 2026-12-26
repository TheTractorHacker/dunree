// Copyright (c) 2026 Foley IT. Part of Dunree, licensed under AGPL-3.0. This file is new in Dunree.

package sshprox

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TheTractorHacker/dunree/mod/destguard"
	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

/*
	One terminal

	Browser to program: binary messages are keystrokes, text messages are JSON (clientMessage).
	Program to browser: binary messages are the output of the server, text messages are JSON
	(serverMessage). The browser owns the wording: the program sends a code.
*/

type clientMessage struct {
	Type       string   `json:"type"` //start, resize, hostkey, answers, cancel
	Cols       int      `json:"cols,omitempty"`
	Rows       int      `json:"rows,omitempty"`
	Key        string   `json:"key,omitempty"`        //private key file (start), kept in memory only
	Passphrase string   `json:"passphrase,omitempty"` //of that key
	Accept     bool     `json:"accept,omitempty"`     //hostkey
	Answers    []string `json:"answers,omitempty"`
}

type prompt struct {
	Text string `json:"text"`
	Echo bool   `json:"echo"`
}

type serverMessage struct {
	Type        string   `json:"type"` //target, hostkey, prompt, banner, ready, end
	Title       string   `json:"title,omitempty"`
	KeyType     string   `json:"keyType,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Text        string   `json:"text,omitempty"` //instruction or banner of the server
	Prompts     []prompt `json:"prompts,omitempty"`
	Code        string   `json:"code,omitempty"`   //why it ended
	Detail      string   `json:"detail,omitempty"` //technical detail for the administrator
}

// Why a terminal ended
const (
	endClosed      = "closed"          //the server ended the session
	endSignedOut   = "signed_out"      //the administrator is not signed in any more
	endIdle        = "idle"            //nothing happened for too long
	endLink        = "link"            //ticket unknown, used or expired
	endTimeout     = "timeout"         //no answer in time
	endUnreachable = "unreachable"     //no connection to the server
	endAuth        = "auth"            //sign-in refused
	endHostChanged = "hostkey_changed" //the server's identity changed
	endHostRefused = "hostkey_refused" //the administrator did not accept the server
	endBadKey      = "bad_key"         //the private key cannot be read
	endFailed      = "failed"          //anything else
)

var (
	promptTimeout    = 2 * time.Minute //to answer a question
	handshakeTimeout = 5 * time.Minute //for the whole sign-in, questions included
	dialTimeout      = 10 * time.Second
	pingEvery        = 30 * time.Second
	writeTimeout     = 30 * time.Second
)

const (
	maxMessage = 256 << 10
	maxKey     = 64 << 10
)

type session struct {
	manager *Manager
	ws      *websocket.Conn
	ctx     context.Context
	cancel  context.CancelFunc

	writeMu  sync.Mutex
	replies  chan clientMessage //start, hostkey, answers
	input    chan []byte        //keystrokes
	last     atomic.Int64       //time of the last traffic (unix nanoseconds)
	answered atomic.Bool        //a password or another answer was given to the server

	mu         sync.Mutex
	cols, rows int
	shell      *ssh.Session
	endCode    string //first reason wins
	endDetail  string
}

// fail records why the terminal ends and ends it
func (s *session) fail(code, detail string) {
	s.mu.Lock()
	if s.endCode == "" {
		s.endCode, s.endDetail = code, detail
	}
	s.mu.Unlock()
	s.cancel()
}

// note records the reason without ending: the caller is about to return
func (s *session) note(code, detail string) {
	s.mu.Lock()
	if s.endCode == "" {
		s.endCode, s.endDetail = code, detail
	}
	s.mu.Unlock()
}

func (s *session) send(m serverMessage) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return s.write(websocket.TextMessage, b)
}

func (s *session) write(kind int, b []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.ws.SetWriteDeadline(time.Now().Add(writeTimeout))
	return s.ws.WriteMessage(kind, b)
}

func (s *session) serve(w http.ResponseWriter, r *http.Request, target Target, ok bool, stillAllowed func() bool) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }} //checked by ServeTerminal
	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	s.ws = ws
	defer ws.Close()
	if !ok {
		s.send(serverMessage{Type: "end", Code: endLink})
		s.goodbye()
		return
	}
	s.replies = make(chan clientMessage, 1)
	s.input = make(chan []byte, 64)
	s.touch()

	title := target.Username + "@" + target.Host
	if target.Port != 22 {
		title += ":" + strconv.Itoa(target.Port)
	}
	logf("%q opened a terminal to %s", r.RemoteAddr, title)
	defer logf("terminal to %s closed", title)

	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		s.read()
	}()
	go s.watch(stillAllowed)

	s.send(serverMessage{Type: "target", Title: title})
	s.run(target)
	s.cancel()

	s.mu.Lock()
	code, detail := s.endCode, s.endDetail
	s.mu.Unlock()
	if code == "" {
		code = endClosed
	}
	s.send(serverMessage{Type: "end", Code: code, Detail: detail})
	s.goodbye()
	ws.Close()
	<-readerDone
}

// goodbye closes the WebSocket politely, so that the last message arrives
func (s *session) goodbye() {
	s.ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
}

// read is the only reader of the WebSocket. When the socket goes, the terminal goes
func (s *session) read() {
	defer s.cancel()
	s.ws.SetReadLimit(maxMessage)
	alive := func() { s.ws.SetReadDeadline(time.Now().Add(3 * pingEvery)) }
	s.ws.SetPongHandler(func(string) error { alive(); return nil })
	for {
		alive()
		kind, data, err := s.ws.ReadMessage()
		if err != nil {
			return
		}
		if kind == websocket.BinaryMessage {
			s.touch()
			select {
			case s.input <- data:
			case <-s.ctx.Done():
				return
			}
			continue
		}
		var m clientMessage
		if json.Unmarshal(data, &m) != nil {
			return
		}
		switch m.Type {
		case "resize":
			s.resize(m.Cols, m.Rows)
		case "cancel":
			return
		default:
			select {
			case s.replies <- m:
			default: //not asked for
			}
		}
	}
}

// watch ends the terminal when the account is signed out or nothing happens, and keeps the socket alive
func (s *session) watch(stillAllowed func() bool) {
	check := time.NewTicker(s.manager.CheckEvery)
	defer check.Stop()
	ping := time.NewTicker(pingEvery)
	defer ping.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-check.C:
			if stillAllowed != nil && !stillAllowed() {
				s.fail(endSignedOut, "")
			} else if time.Since(time.Unix(0, s.last.Load())) > s.manager.IdleTimeout {
				s.fail(endIdle, "")
			}
		case <-ping.C:
			if s.ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(writeTimeout)) != nil {
				s.cancel()
			}
		}
	}
}

func (s *session) touch() { s.last.Store(time.Now().UnixNano()) }

func (s *session) resize(cols, rows int) {
	if cols < 2 || rows < 2 || cols > 1000 || rows > 1000 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cols, s.rows = cols, rows
	if s.shell != nil {
		s.shell.WindowChange(rows, cols)
	}
}

// ask sends a question and waits for the answer of the given type
func (s *session) ask(question *serverMessage, want string) (clientMessage, bool) {
	if question != nil {
		if s.send(*question) != nil {
			return clientMessage{}, false
		}
	}
	timeout := time.NewTimer(promptTimeout)
	defer timeout.Stop()
	for {
		select {
		case m := <-s.replies:
			if m.Type == want {
				s.touch()
				return m, true
			}
		case <-timeout.C:
			s.fail(endTimeout, "")
			return clientMessage{}, false
		case <-s.ctx.Done():
			return clientMessage{}, false
		}
	}
}

// authMethods are the ways to sign in, asking the browser as the server asks for them
func (s *session) authMethods(start clientMessage) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if start.Key != "" {
		if len(start.Key) > maxKey {
			return nil, errors.New("the key file is too large")
		}
		var signer ssh.Signer
		var err error
		if start.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(start.Key), []byte(start.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(start.Key))
		}
		if err != nil {
			return nil, err
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	questions := func(text string, prompts []prompt) ([]string, error) {
		m, ok := s.ask(&serverMessage{Type: "prompt", Text: text, Prompts: prompts}, "answers")
		if !ok || len(m.Answers) != len(prompts) {
			return nil, errors.New("no answer")
		}
		return m.Answers, nil
	}
	password := func() (string, error) {
		a, err := questions("", []prompt{{Text: "Password:"}})
		if err != nil {
			return "", err
		}
		return a[0], nil
	}
	interactive := func(name, instruction string, texts []string, echos []bool) ([]string, error) {
		if len(texts) == 0 {
			return []string{}, nil
		}
		prompts := make([]prompt, len(texts))
		for i := range texts {
			prompts[i] = prompt{Text: texts[i], Echo: i < len(echos) && echos[i]}
		}
		return questions(strings.TrimSpace(name+"\n"+instruction), prompts)
	}
	return append(methods,
		ssh.RetryableAuthMethod(ssh.PasswordCallback(password), 3),
		ssh.RetryableAuthMethod(ssh.KeyboardInteractive(interactive), 3)), nil
}

// run signs in and runs the shell until it or the terminal ends
func (s *session) run(target Target) {
	start, ok := s.ask(nil, "start")
	if !ok {
		return
	}
	s.resize(start.Cols, start.Rows)
	methods, err := s.authMethods(start)
	if err != nil {
		s.note(endBadKey, "")
		return
	}

	port := strconv.Itoa(target.Port)
	name := net.JoinHostPort(target.Host, port)
	dial := name
	if target.DialAddr != "" {
		dial = net.JoinHostPort(target.DialAddr, port)
	}
	conn, err := destguard.DialTimeout("tcp", dial, dialTimeout)
	if err != nil {
		s.note(endUnreachable, err.Error())
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(s.ctx, func() { conn.Close() })
	defer stop()

	file := s.manager.KnownHostsFile
	config := &ssh.ClientConfig{
		User:              target.Username,
		Auth:              methods,
		HostKeyAlgorithms: knownKeyAlgorithms(file, name, conn.RemoteAddr()),
		BannerCallback: func(text string) error {
			return s.send(serverMessage{Type: "banner", Text: text})
		},
	}
	verify := hostKeyCallback(file, func(_, keyType, fingerprint string) bool {
		m, ok := s.ask(&serverMessage{Type: "hostkey", KeyType: keyType, Fingerprint: fingerprint}, "hostkey")
		return ok && m.Accept
	})
	trusted := false
	config.HostKeyCallback = func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := verify(hostname, remote, key)
		switch {
		case err == nil:
			trusted = true
		case errors.Is(err, errHostKeyChanged):
			s.note(endHostChanged, hostChangedDetail(file, name))
		case errors.Is(err, errHostKeyRefused):
			s.note(endHostRefused, "")
		}
		return err
	}

	conn.SetDeadline(time.Now().Add(handshakeTimeout))
	c, chans, reqs, err := ssh.NewClientConn(conn, name, config)
	if err != nil {
		switch {
		case s.ctx.Err() != nil:
		case strings.Contains(err.Error(), "no common algorithm for host key") && len(config.HostKeyAlgorithms) > 0:
			//the server has no key of a type on record any more
			s.note(endHostChanged, hostChangedDetail(file, name))
		case trusted && signInRefused(err):
			s.note(endAuth, "")
		default:
			s.note(endFailed, err.Error())
		}
		return
	}
	conn.SetDeadline(time.Time{})
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()

	if err := s.shellOn(client); err != nil && s.ctx.Err() == nil {
		s.note(endFailed, err.Error())
	}
}

// signInRefused tells whether a handshake that got past the host key failed because the server did not let the user in.
// The SSH library has no error type for this and words it in three ways.
func signInRefused(err error) bool {
	for _, text := range []string{
		"unable to authenticate",                   //every method was tried
		"too many authentication failures",         //the server hung up (OpenSSH MaxAuthTries)
		"unexpected message type 51 (expected 60)", //"keyboard-interactive" refused without asking anything
	} {
		if strings.Contains(strings.ToLower(err.Error()), text) {
			return true
		}
	}
	return false
}

func hostChangedDetail(file, name string) string {
	host, port, err := net.SplitHostPort(name)
	if err == nil && port == "22" {
		name = host
	} else if err == nil {
		name = "[" + host + "]:" + port
	}
	return name + " in " + file
}

func (s *session) shellOn(client *ssh.Client) error {
	shell, err := client.NewSession()
	if err != nil {
		return err
	}
	defer shell.Close()
	s.mu.Lock()
	cols, rows := s.cols, s.rows
	s.mu.Unlock()
	if err := shell.RequestPty("xterm-256color", rows, cols, ssh.TerminalModes{ssh.ECHO: 1}); err != nil {
		return err
	}
	stdin, err := shell.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := shell.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := shell.StderrPipe()
	if err != nil {
		return err
	}
	if err := shell.Shell(); err != nil {
		return err
	}
	s.mu.Lock()
	s.shell = shell
	s.mu.Unlock()
	s.touch()
	if err := s.send(serverMessage{Type: "ready"}); err != nil {
		return err
	}

	var output sync.WaitGroup
	for _, r := range []io.Reader{stdout, stderr} {
		output.Add(1)
		go func(r io.Reader) {
			defer output.Done()
			buf := make([]byte, 32<<10)
			for {
				n, err := r.Read(buf)
				if n > 0 {
					s.touch()
					if s.write(websocket.BinaryMessage, buf[:n]) != nil {
						s.cancel()
						return
					}
				}
				if err != nil {
					return
				}
			}
		}(r)
	}
	go func() {
		for {
			select {
			case data := <-s.input:
				if _, err := stdin.Write(data); err != nil {
					return
				}
			case <-s.ctx.Done():
				return
			}
		}
	}()
	go func() { //notice a server that went away
		tick := time.NewTicker(pingEvery)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				if _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
					s.cancel()
					return
				}
			case <-s.ctx.Done():
				return
			}
		}
	}()

	output.Wait()
	shell.Wait() //its error is the exit status of the remote shell
	return nil
}
