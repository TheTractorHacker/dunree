package streamproxy_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheTractorHacker/dunree/mod/info/logger"
	"github.com/TheTractorHacker/dunree/mod/streamproxy"
)

func gameMgr(t *testing.T, on *atomic.Bool) *streamproxy.Manager {
	t.Helper()
	lg, _ := logger.NewFmtLogger()
	opt := &streamproxy.Options{DefaultTimeout: 1, ConfigStore: t.TempDir(), Logger: lg}
	if on != nil {
		opt.StatsEnabled = on.Load
	}
	m, err := streamproxy.NewStreamProxy(opt)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func tcpEcho(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return l.Addr().String()
}

func udpEcho(t *testing.T) string {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			c.WriteToUDP(buf[:n], a)
		}
	}()
	return c.LocalAddr().String()
}

func freeUDPAddr(t *testing.T) string {
	t.Helper()
	p, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	a := p.LocalAddr().String()
	p.Close()
	return a
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func dialRetry(t *testing.T, addr string) net.Conn {
	t.Helper()
	var c net.Conn
	var err error
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err = net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			return c
		}
		if time.Now().After(deadline) {
			t.Fatalf("cannot connect to %s: %v", addr, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func echoRoundTrip(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != msg {
		t.Fatalf("echo = %q, %v", buf, err)
	}
}

/* presets */

func TestGamePresetsAreSane(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range streamproxy.GamePresets {
		if p.ID == "" || p.Name == "" || p.Blurb == "" || p.Hint == "" || len(p.Ports) == 0 {
			t.Errorf("preset %+v is incomplete", p)
		}
		if seen[p.ID] {
			t.Errorf("duplicate preset id %s", p.ID)
		}
		seen[p.ID] = true
		for _, gp := range p.Ports {
			if !gp.TCP && !gp.UDP {
				t.Errorf("%s: a port without a protocol", p.ID)
			}
			if gp.Port < 0 || gp.Port > 65535 || (gp.Port == 0 && !p.Generic) {
				t.Errorf("%s: bad port %d", p.ID, gp.Port)
			}
		}
	}
	for _, id := range []string{"minecraft-java", "minecraft-bedrock", "valheim", "terraria", "rust", "cs2", "factorio", "generic-tcp", "generic-udp", "generic-both"} {
		if !seen[id] {
			t.Errorf("missing preset %s", id)
		}
	}
}

func TestBuildGameRules(t *testing.T) {
	m := gameMgr(t, nil)
	r, err := m.BuildGameRules("minecraft-java", "", "", "10.0.0.5", "", "")
	if err != nil || len(r) != 1 || !r[0].UseTCP || r[0].UseUDP || r[0].ListeningAddr != ":25565" || r[0].ProxyAddr != "10.0.0.5:25565" || r[0].GameType != "minecraft-java" || r[0].Name != "Minecraft: Java Edition" {
		t.Fatalf("minecraft-java = %+v, %v", r, err)
	}
	r, err = m.BuildGameRules("minecraft-bedrock", "Kids", "", "mc.lan:19140", "", "")
	if err != nil || len(r) != 1 || !r[0].UseUDP || r[0].UseTCP || r[0].ProxyAddr != "mc.lan:19140" || r[0].ListeningAddr != ":19132" || r[0].Name != "Kids" {
		t.Fatalf("bedrock with a different target port = %+v, %v", r, err)
	}
	r, err = m.BuildGameRules("valheim", "", "", "10.0.0.6", "", "")
	if err != nil || len(r) != 3 || !strings.HasSuffix(r[1].Name, "(2457)") || r[2].ListeningAddr != ":2458" || !r[0].UseUDP {
		t.Fatalf("valheim = %+v, %v", r, err)
	}
	if _, err = m.BuildGameRules("valheim", "", "", "10.0.0.6", "3000", ""); err == nil {
		t.Fatal("a fixed-port game must refuse a custom port")
	}
	r, err = m.BuildGameRules("cs2", "", "", "10.0.0.7", "", "")
	if err != nil || len(r) != 1 || !r[0].UseTCP || !r[0].UseUDP {
		t.Fatalf("cs2 must be one rule on TCP and UDP: %+v, %v", r, err)
	}
	if _, err = m.BuildGameRules("generic-udp", "x", "", "10.0.0.8", "", ""); err == nil {
		t.Fatal("a generic game needs a port")
	}
	r, err = m.BuildGameRules("generic-udp", "x", "0.0.0.0", "10.0.0.8", "5000", "")
	if err != nil || r[0].ListeningAddr != "0.0.0.0:5000" || r[0].ProxyAddr != "10.0.0.8:5000" || r[0].GameType != "generic-udp" {
		t.Fatalf("generic = %+v, %v", r, err)
	}
	if _, err = m.BuildGameRules("nope", "", "", "10.0.0.5", "", ""); err == nil {
		t.Fatal("unknown preset must fail")
	}
	if _, err = m.BuildGameRules("terraria", "", "", "", "", ""); err == nil {
		t.Fatal("missing target must fail")
	}
}

func gpost(h http.HandlerFunc, path string, v url.Values) map[string]interface{} {
	req := httptest.NewRequest("POST", path, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h(w, req)
	var out map[string]interface{}
	var arr []interface{}
	body := w.Body.Bytes()
	if json.Unmarshal(body, &out) != nil {
		json.Unmarshal(body, &arr)
		out = map[string]interface{}{"list": arr}
	}
	return out
}

func TestAddGameHandlerCreatesAllOrNothing(t *testing.T) {
	m := gameMgr(t, nil)
	res := gpost(m.HandleAddGameProxy, "/x", url.Values{"preset": {"valheim"}, "target": {"10.0.0.6"}, "listenHost": {"127.0.0.1"}})
	list, _ := res["list"].([]interface{})
	if len(list) != 3 || len(m.Configs) != 3 {
		t.Fatalf("valheim should create 3 rules, got %v (%d)", res, len(m.Configs))
	}
	// the same game again: names/ports clash, nothing new may be left behind
	res = gpost(m.HandleAddGameProxy, "/x", url.Values{"preset": {"valheim"}, "target": {"10.0.0.6"}, "listenHost": {"127.0.0.1"}})
	if res["error"] == nil || len(m.Configs) != 3 {
		t.Fatalf("a clash must fail without leaving rules: %v (%d)", res, len(m.Configs))
	}
	// a rule on a port that is taken by a later port of the same game
	m2 := gameMgr(t, nil)
	m2.NewConfig(&streamproxy.ProxyRelayOptions{Name: "taken", ListeningAddr: ":2458", ProxyAddr: "10.0.0.1:1", UseUDP: true})
	res = gpost(m2.HandleAddGameProxy, "/x", url.Values{"preset": {"valheim"}, "target": {"10.0.0.6"}})
	if res["error"] == nil || len(m2.Configs) != 1 {
		t.Fatalf("port clash on the third port must create nothing: %v (%d)", res, len(m2.Configs))
	}
	// the ping switch only sticks on a Minecraft Java rule
	m3 := gameMgr(t, nil)
	gpost(m3.HandleAddGameProxy, "/x", url.Values{"preset": {"minecraft-java"}, "target": {"10.0.0.6"}, "mcStatusPing": {"true"}})
	gpost(m3.HandleAddGameProxy, "/x", url.Values{"preset": {"terraria"}, "target": {"10.0.0.6"}, "mcStatusPing": {"true"}})
	if !m3.Configs[0].MCStatusPing || m3.Configs[1].MCStatusPing {
		t.Fatalf("ping flags: %v %v", m3.Configs[0].MCStatusPing, m3.Configs[1].MCStatusPing)
	}
	// editing: the ping cannot be switched on for another game
	res = gpost(m3.HandleEditProxyConfigs, "/x", url.Values{"uuid": {m3.Configs[1].UUID}, "mcStatusPing": {"true"}})
	if res["error"] == nil {
		t.Fatalf("ping for terraria must be refused: %v", res)
	}
}

/* statistics */

func TestTCPStatsCountAndGate(t *testing.T) {
	var on atomic.Bool
	on.Store(true)
	m := gameMgr(t, &on)
	target := tcpEcho(t)
	listen := freeLoopbackAddr(t)
	id := m.NewConfig(&streamproxy.ProxyRelayOptions{Name: "g", ListeningAddr: listen, ProxyAddr: target, UseTCP: true, Timeout: 1, GameType: "terraria"})
	cfg, _ := m.GetConfigByUUID(id)
	if err := cfg.Start(); err != nil {
		t.Fatal(err)
	}
	defer cfg.Stop()

	c1 := dialRetry(t, listen)
	echoRoundTrip(t, c1, "hello")
	c2 := dialRetry(t, listen)
	echoRoundTrip(t, c2, "worldwide")
	waitFor(t, "two open connections", func() bool { return cfg.Stats().CurrentConnections == 2 })
	s := cfg.Stats()
	if !s.Enabled || s.TotalConnections != 2 || s.PeakConcurrent != 2 || s.BytesIn != 14 || s.BytesOut != 14 || s.UniqueClientsToday != 1 {
		t.Fatalf("stats = %+v", s)
	}
	if len(s.TopClients) != 1 || s.TopClients[0].IP != "127.0.0.1" || s.TopClients[0].Connections != 2 || s.TopClients[0].BytesIn != 14 {
		t.Fatalf("top clients = %+v", s.TopClients)
	}
	if s.Backend != "up" {
		t.Fatalf("backend = %s", s.Backend)
	}
	c1.Close()
	c2.Close()
	waitFor(t, "connections to close", func() bool { return cfg.Stats().CurrentConnections == 0 })
	if cfg.Stats().PeakConcurrent != 2 {
		t.Fatal("the peak must stay")
	}

	// switch off: nothing is shown and nothing is counted
	on.Store(false)
	if s := cfg.Stats(); s.Enabled || s.TotalConnections != 0 || len(s.TopClients) != 0 {
		t.Fatalf("with the switch off: %+v", s)
	}
	c3 := dialRetry(t, listen)
	echoRoundTrip(t, c3, "silent")
	c3.Close()
	time.Sleep(100 * time.Millisecond)
	on.Store(true)
	if s := cfg.Stats(); s.TotalConnections != 2 || s.BytesIn != 14 {
		t.Fatalf("traffic while the switch was off was counted: %+v", s)
	}
	cfg.ResetStats()
	if s := cfg.Stats(); s.TotalConnections != 0 || s.BytesIn != 0 {
		t.Fatalf("reset: %+v", s)
	}
}

func TestUDPStatsSessionsAndExpiry(t *testing.T) {
	var on atomic.Bool
	on.Store(true)
	m := gameMgr(t, &on)
	target := udpEcho(t)
	listen := freeUDPAddr(t)
	id := m.NewConfig(&streamproxy.ProxyRelayOptions{Name: "u", ListeningAddr: listen, ProxyAddr: target, UseUDP: true, Timeout: 1})
	cfg, _ := m.GetConfigByUUID(id)
	if err := cfg.Start(); err != nil {
		t.Fatal(err)
	}
	defer cfg.Stop()
	time.Sleep(300 * time.Millisecond)

	for i := 0; i < 3; i++ {
		c, err := net.Dial("udp", listen)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		for k := 0; k < 2; k++ {
			c.Write([]byte("abcd"))
			buf := make([]byte, 16)
			if n, err := c.Read(buf); err != nil || string(buf[:n]) != "abcd" {
				t.Fatalf("udp echo: %v", err)
			}
		}
	}
	s := cfg.Stats()
	if s.CurrentConnections != 3 || s.TotalConnections != 3 || s.BytesIn != 24 || s.BytesOut != 24 || s.UniqueClientsToday != 1 {
		t.Fatalf("udp stats = %+v", s)
	}
	if s.Backend != "unknown" {
		t.Fatalf("a UDP only rule cannot be probed, got %s", s.Backend)
	}
	// sessions expire after the idle timeout (1 s)
	waitFor(t, "idle sessions to expire", func() bool { return cfg.Stats().CurrentConnections == 0 })
	if cfg.Stats().TotalConnections != 3 {
		t.Fatal("total must stay after expiry")
	}
}

/* Minecraft status */

func varint(v uint32) []byte {
	var b []byte
	for {
		if v&^0x7f == 0 {
			return append(b, byte(v))
		}
		b = append(b, byte(v&0x7f)|0x80)
		v >>= 7
	}
}

func mcPacket(id int, payload []byte) []byte {
	body := append(varint(uint32(id)), payload...)
	return append(varint(uint32(len(body))), body...)
}

func mcStatusPacket(js string) []byte {
	return mcPacket(0, append(varint(uint32(len(js))), js...))
}

// packetBody drops the length prefix of a packet
func packetBody(p []byte) []byte {
	n := 1
	for p[n-1]&0x80 != 0 {
		n++
	}
	return p[n:]
}

func TestParseMCStatus(t *testing.T) {
	body := mcStatusPacket(`{"version":{"name":"Paper 1.21","protocol":767},"players":{"max":20,"online":3},"description":{"text":"§aHello ","extra":[{"text":"§l<b>World</b>"}]}}`)
	st, err := streamproxy.ParseMCStatus(packetBody(body))
	if err != nil || !st.OK || st.Online != 3 || st.Max != 20 || st.Version != "Paper 1.21" {
		t.Fatalf("parse = %+v, %v", st, err)
	}
	if st.Motd != "Hello <b>World</b>" {
		t.Fatalf("motd should be plain text without colour codes, got %q", st.Motd)
	}

	bad := map[string][]byte{
		"empty":            {},
		"wrong id":         mcPacket(1, nil)[1:],
		"oversized varint": {0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
		"huge length":      append([]byte{0x00}, varint(0x7fffffff)...),
		"truncated":        append([]byte{0x00, 0x20}, []byte(`{"a"`)...),
		"not json":         append([]byte{0x00, 0x05}, []byte("<html")...),
	}
	for name, b := range bad {
		if st, err := streamproxy.ParseMCStatus(b); err == nil {
			t.Errorf("%s: expected an error, got %+v", name, st)
		}
	}

	// a chat component nested far deeper than allowed must not be followed (and must not crash)
	deep := strings.Repeat(`{"text":"x","extra":[`, 200) + `{"text":"end"}` + strings.Repeat(`]}`, 200)
	b := mcStatusPacket(`{"description":` + deep + `}`)
	st, err = streamproxy.ParseMCStatus(packetBody(b))
	if err != nil || strings.Contains(st.Motd, "end") || len(st.Motd) > 200*4 {
		t.Fatalf("deep chat: %v %q", err, st.Motd)
	}

	// numbers are clamped, the message is cut at 200 characters, control characters are removed
	b = mcStatusPacket(`{"players":{"max":-5,"online":999999999999},"description":"` + strings.Repeat("a", 5000) + `\u0007‮"}`)
	st, err = streamproxy.ParseMCStatus(packetBody(b))
	if err != nil || len([]rune(st.Motd)) > 200 || st.Max != 0 || st.Online > 10000000 || strings.ContainsAny(st.Motd, "\u0007‮") {
		t.Fatalf("clamp: %v %+v", err, st)
	}
}

// fakeMC serves one status answer and records what the client sent
func fakeMC(t *testing.T, answer func(c net.Conn), got chan<- []byte) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 512)
				n, _ := c.Read(buf)
				if got != nil {
					got <- append([]byte{}, buf[:n]...)
				}
				answer(c)
			}()
		}
	}()
	return l.Addr().String()
}

func TestProbeMinecraftReadOnly(t *testing.T) {
	got := make(chan []byte, 2)
	addr := fakeMC(t, func(c net.Conn) {
		c.Write(mcStatusPacket(`{"version":{"name":"1.21"},"players":{"max":10,"online":2},"description":"A server"}`))
		// anything else the client sends would be a second request
		b := make([]byte, 64)
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if n, _ := c.Read(b); n > 0 {
			got <- append([]byte("EXTRA:"), b[:n]...)
		}
	}, got)
	st := streamproxy.ProbeMinecraft(addr, streamproxy.ProxyProtocolDisabled, 2*time.Second)
	if !st.OK || st.Online != 2 || st.Max != 10 || st.Motd != "A server" {
		t.Fatalf("probe = %+v", st)
	}
	sent := <-got
	// handshake (id 0, protocol -1, host, port, state 1) followed by the empty status request 01 00, nothing else
	if !bytes.HasSuffix(sent, []byte{0x01, 0x00}) {
		t.Fatalf("unexpected bytes sent: %x", sent)
	}
	host, port, _ := net.SplitHostPort(addr)
	pn, _ := strconv.Atoi(port)
	hs := append(varint(0), 0xff, 0xff, 0xff, 0xff, 0x0f)
	hs = append(hs, varint(uint32(len(host)))...)
	hs = append(hs, host...)
	hs = append(hs, byte(pn>>8), byte(pn), 1)
	want := append(varint(uint32(len(hs))), hs...)
	want = append(want, 0x01, 0x00)
	if !bytes.Equal(sent, want) {
		t.Fatalf("sent %x, want %x", sent, want)
	}
	select {
	case extra := <-got:
		t.Fatalf("the probe sent more than the handshake and the status request: %x", extra)
	default:
	}
}

func TestProbeMinecraftHostile(t *testing.T) {
	cases := map[string]func(c net.Conn){
		"silent":        func(c net.Conn) { time.Sleep(3 * time.Second) },
		"giant length":  func(c net.Conn) { c.Write(varint(50 * 1024 * 1024)); c.Write([]byte("x")) },
		"long varint":   func(c net.Conn) { c.Write([]byte{0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01}) },
		"short answer":  func(c net.Conn) { c.Write([]byte{0x05, 0x00, 0x01}) },
		"not minecraft": func(c net.Conn) { c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")) },
	}
	for name, fn := range cases {
		addr := fakeMC(t, fn, nil)
		start := time.Now()
		st := streamproxy.ProbeMinecraft(addr, streamproxy.ProxyProtocolDisabled, 500*time.Millisecond)
		if st.OK || st.Error == "" {
			t.Errorf("%s: expected a plain error, got %+v", name, st)
		}
		if time.Since(start) > 2*time.Second {
			t.Errorf("%s: the probe did not give up in time (%v)", name, time.Since(start))
		}
	}
	if st := streamproxy.ProbeMinecraft("127.0.0.1:1", streamproxy.ProxyProtocolDisabled, 500*time.Millisecond); st.OK || st.Error == "" {
		t.Fatalf("closed port: %+v", st)
	}
	if st := streamproxy.ProbeMinecraft("not-an-address", streamproxy.ProxyProtocolDisabled, 500*time.Millisecond); st.OK {
		t.Fatalf("bad address: %+v", st)
	}
}

func TestProbeMinecraftSendsLocalProxyHeader(t *testing.T) {
	got := make(chan []byte, 1)
	addr := fakeMC(t, func(c net.Conn) { c.Write(mcStatusPacket(`{"players":{"max":1,"online":0},"description":"x"}`)) }, got)
	st := streamproxy.ProbeMinecraft(addr, streamproxy.ProxyProtocolV2, 2*time.Second)
	if !st.OK {
		t.Fatalf("probe = %+v", st)
	}
	sent := <-got
	if !bytes.HasPrefix(sent, []byte("\r\n\r\n\x00\r\nQUIT\n")) || sent[12] != 0x20 {
		t.Fatalf("expected a PROXY v2 LOCAL header first, got %x", sent[:16])
	}
}

func TestStatsIncludeMinecraftOnlyWhenOn(t *testing.T) {
	var on atomic.Bool
	on.Store(true)
	m := gameMgr(t, &on)
	addr := fakeMC(t, func(c net.Conn) { c.Write(mcStatusPacket(`{"players":{"max":8,"online":1},"description":"hi"}`)) }, nil)
	id := m.NewConfig(&streamproxy.ProxyRelayOptions{Name: "mc", ListeningAddr: freeLoopbackAddr(t), ProxyAddr: addr, UseTCP: true, GameType: "minecraft-java"})
	cfg, _ := m.GetConfigByUUID(id)
	if cfg.Stats().Minecraft != nil {
		t.Fatal("the player count must be off by default")
	}
	cfg.MCStatusPing = true
	s := cfg.Stats()
	if s.Minecraft == nil || !s.Minecraft.OK || s.Minecraft.Online != 1 {
		t.Fatalf("minecraft = %+v", s.Minecraft)
	}
	on.Store(false)
	if s := cfg.Stats(); s.Minecraft != nil || s.Enabled {
		t.Fatalf("with the switch off nothing may be probed: %+v", s)
	}
}

/* a game server of several ports is one thing in the statistics */

func gget(h http.HandlerFunc, path string) map[string]interface{} {
	w := httptest.NewRecorder()
	h(w, httptest.NewRequest("GET", path, nil))
	var out map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &out)
	return out
}

func TestGroupStatsAndReset(t *testing.T) {
	m := gameMgr(t, nil)
	res := gpost(m.HandleAddGameProxy, "/x", url.Values{"preset": {"valheim"}, "target": {"10.0.0.6"}, "listenHost": {"127.0.0.1"}})
	list, _ := res["list"].([]interface{})
	if len(list) != 3 {
		t.Fatalf("created: %v", res)
	}
	group := m.Configs[0].GameGroup
	if group == "" {
		t.Fatal("valheim rules must share a group")
	}
	// each port sees one player and some traffic
	for _, c := range m.Configs {
		s := c.Stats()
		if !s.Enabled || s.AnsweringPct != -1 || len(s.Hours) != 24 {
			t.Fatalf("fresh snapshot: %+v", s)
		}
	}
	// the group call answers for all three, an unknown group is an error
	got := gget(m.HandleGetStats, "/api/streamprox/stats?group="+group)
	if got["Enabled"] != true || got["error"] != nil {
		t.Fatalf("group stats: %v", got)
	}
	if bad := gget(m.HandleGetStats, "/api/streamprox/stats?group=nope"); bad["error"] == nil {
		t.Fatalf("unknown group must be an error: %v", bad)
	}
	if r := gpost(m.HandleResetStats, "/x", url.Values{"group": {group}}); r != nil && r["error"] != nil {
		t.Fatalf("reset group: %v", r)
	}
	// the list summary carries what the new list shows and nothing when the switch is off
	sum := gget(m.HandleStatsSummary, "/api/streamprox/stats/summary")
	rules, _ := sum["Rules"].(map[string]interface{})
	one, _ := rules[m.Configs[0].UUID].(map[string]interface{})
	for _, k := range []string{"Current", "TodayIn", "TodayOut", "Peak", "Backend", "Spark"} {
		if _, ok := one[k]; !ok {
			t.Fatalf("summary lacks %s: %v", k, one)
		}
	}
	if one["Backend"] != "unknown" {
		t.Fatalf("a stopped rule is never reported as up or down: %v", one["Backend"])
	}
}
