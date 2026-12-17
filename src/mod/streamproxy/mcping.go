package streamproxy

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/TheTractorHacker/dunree/mod/adminallow"
	proxyproto "github.com/pires/go-proxyproto"
)

/*
	Minecraft: Java Edition server status

	Optional and off by default. It opens a connection to the server (the rule's target) and sends the same two packets
	a player's server list sends: a handshake that asks for "status", and the empty status request. It reads the one
	answer (players online / maximum, version, message of the day) and closes the connection. Nothing is sent that
	could change the server, and no "ping" packet is sent, so the server logs at most one short connection.

	The answer comes from the server, so it is treated as untrusted: sizes are capped, the message of the day is
	flattened to plain text (never HTML) and cleaned of colour codes and control characters.
*/

const (
	mcMaxPacket    = 256 * 1024 // larger answers (a huge favicon) are refused
	mcMaxMotdRunes = 200
	mcMaxVersion   = 64
	mcMaxChatDepth = 8
	mcProbeTimeout = 3 * time.Second
	mcCacheTTL     = 15 * time.Second
)

// MCStatus is the cleaned answer of a Minecraft Java server
type MCStatus struct {
	OK        bool
	Error     string // plain words; empty when OK
	Online    int
	Max       int
	Version   string
	Motd      string // plain text only
	LatencyMs int
	CheckedAt int64
}

func appendVarInt(b []byte, v uint32) []byte {
	for {
		if v&^0x7f == 0 {
			return append(b, byte(v))
		}
		b = append(b, byte(v&0x7f)|0x80)
		v >>= 7
	}
}

func appendMCString(b []byte, s string) []byte {
	b = appendVarInt(b, uint32(len(s)))
	return append(b, s...)
}

// readVarInt reads a Minecraft VarInt (at most 5 bytes)
func readVarInt(r io.ByteReader) (int32, error) {
	var v uint32
	for i := 0; i < 5; i++ {
		c, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		v |= uint32(c&0x7f) << (7 * uint(i))
		if c&0x80 == 0 {
			return int32(v), nil
		}
	}
	return 0, errors.New("a number in the answer is too long")
}

// parseVarIntBytes reads a VarInt from a slice and returns the value and bytes used
func parseVarIntBytes(b []byte) (int32, int, error) {
	var v uint32
	for i := 0; i < 5; i++ {
		if i >= len(b) {
			return 0, 0, errors.New("the answer ended early")
		}
		v |= uint32(b[i]&0x7f) << (7 * uint(i))
		if b[i]&0x80 == 0 {
			return int32(v), i + 1, nil
		}
	}
	return 0, 0, errors.New("a number in the answer is too long")
}

// cleanText turns server text into plain, short, safe text: Minecraft colour codes, control characters and invalid UTF-8 are removed
func cleanText(s string, limit int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	var out []rune
	skip := false
	for _, r := range s {
		if skip {
			skip = false
			continue
		}
		if r == '§' {
			skip = true
			continue
		}
		if r == '\n' || r == '\r' || r == '\t' {
			r = ' '
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x202e || r == 0x2066 || r == 0x2067 || r == 0x2068 || r == 0x2069 {
			continue
		}
		out = append(out, r)
		if len(out) >= limit {
			break
		}
	}
	return strings.Join(strings.Fields(string(out)), " ")
}

// flattenChat flattens a chat component (a string, or an object with text and extra) to text
func flattenChat(v interface{}, depth int, sb *strings.Builder) {
	if depth > mcMaxChatDepth || sb.Len() > mcMaxMotdRunes*4 {
		return
	}
	switch t := v.(type) {
	case string:
		sb.WriteString(t)
	case map[string]interface{}:
		if s, ok := t["text"].(string); ok {
			sb.WriteString(s)
		}
		if ex, ok := t["extra"].([]interface{}); ok {
			for i, e := range ex {
				if i >= 64 {
					break
				}
				flattenChat(e, depth+1, sb)
			}
		}
	case []interface{}:
		for i, e := range t {
			if i >= 64 {
				break
			}
			flattenChat(e, depth+1, sb)
		}
	}
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// ParseMCStatus parses the body of a status response packet (after the length prefix): packet id 0, then the JSON string
func ParseMCStatus(packet []byte) (*MCStatus, error) {
	id, n, err := parseVarIntBytes(packet)
	if err != nil {
		return nil, err
	}
	if id != 0 {
		return nil, errors.New("the server did not send a status answer")
	}
	l, n2, err := parseVarIntBytes(packet[n:])
	if err != nil {
		return nil, err
	}
	rest := packet[n+n2:]
	if l < 0 || int(l) > len(rest) {
		return nil, errors.New("the answer is cut short or its size is wrong")
	}
	var doc struct {
		Version struct {
			Name string `json:"name"`
		} `json:"version"`
		Players struct {
			Max    int `json:"max"`
			Online int `json:"online"`
		} `json:"players"`
		Description interface{} `json:"description"`
	}
	if err := json.Unmarshal(rest[:l], &doc); err != nil {
		return nil, errors.New("the answer is not readable")
	}
	var sb strings.Builder
	flattenChat(doc.Description, 0, &sb)
	return &MCStatus{
		OK:      true,
		Online:  clampInt(doc.Players.Online, 0, 10000000),
		Max:     clampInt(doc.Players.Max, 0, 10000000),
		Version: cleanText(doc.Version.Name, mcMaxVersion),
		Motd:    cleanText(sb.String(), mcMaxMotdRunes),
	}, nil
}

// ProbeMinecraft asks a Minecraft Java server for its status. proxyVersion (0, 1, 2) adds a PROXY "local" header first, for
// servers that insist on one.
func ProbeMinecraft(target string, proxyVersion ProxyProtocolVersion, timeout time.Duration) *MCStatus {
	res := &MCStatus{CheckedAt: time.Now().Unix()}
	fail := func(msg string) *MCStatus { res.Error = msg; return res }
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil {
		return fail("the target address is not valid")
	}
	port, _ := strconv.Atoi(portStr)
	start := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, portStr), timeout)
	if err != nil {
		return fail("the server did not answer")
	}
	defer conn.Close()
	if adminallow.DialBlocked("tcp", conn.RemoteAddr().String()) {
		return fail("this address is not allowed")
	}
	conn.SetDeadline(time.Now().Add(timeout))

	if proxyVersion != ProxyProtocolDisabled {
		h := proxyproto.Header{Version: byte(convertProxyProtocolVersionToInt(proxyVersion)), Command: proxyproto.LOCAL, TransportProtocol: proxyproto.UNSPEC}
		if _, err := h.WriteTo(conn); err != nil {
			return fail("could not talk to the server")
		}
	}

	// Handshake: packet id 0, protocol -1, server address, port, next state 1 (status); then the empty status request
	var hs []byte
	hs = appendVarInt(hs, 0)
	hs = appendVarInt(hs, 0xFFFFFFFF)
	hs = appendMCString(hs, host)
	hs = append(hs, byte(port>>8), byte(port))
	hs = appendVarInt(hs, 1)
	var out []byte
	out = appendVarInt(out, uint32(len(hs)))
	out = append(out, hs...)
	out = append(out, 0x01, 0x00)
	if _, err := conn.Write(out); err != nil {
		return fail("could not talk to the server")
	}

	br := bufio.NewReaderSize(conn, 4096)
	plen, err := readVarInt(br)
	if err != nil {
		return fail("the server did not answer like a Minecraft: Java Edition server")
	}
	if plen < 2 || plen > mcMaxPacket {
		return fail("the answer is empty or too large")
	}
	body := make([]byte, plen)
	if _, err := io.ReadFull(br, body); err != nil {
		return fail("the answer was cut short")
	}
	st, err := ParseMCStatus(body)
	if err != nil {
		return fail(err.Error())
	}
	st.CheckedAt = res.CheckedAt
	st.LatencyMs = int(time.Since(start) / time.Millisecond)
	return st
}
