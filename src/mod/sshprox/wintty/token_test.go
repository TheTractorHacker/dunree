package wintty

import (
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func TestServerNeedsTheSessionTokenAndExpiresWhenUnused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	closed := make(chan struct{})
	s := NewServer(Config{RemoteAddr: "192.0.2.1", RemotePort: 22, Username: "u", Token: "secret", ConnectTimeout: 500 * time.Millisecond}, port)
	s.OnClose = func() { close(closed) }
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()

	get := func(token string) int {
		req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+"/config", nil)
		if token != "" {
			req.AddCookie(&http.Cookie{Name: TokenCookie, Value: token})
		}
		resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get(""); code != http.StatusUnauthorized {
		t.Errorf("without token = %d", code)
	}
	if code := get("wrong"); code != http.StatusUnauthorized {
		t.Errorf("with a wrong token = %d", code)
	}
	if code := get("secret"); code != http.StatusOK {
		t.Errorf("with the token = %d", code)
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Error("a server nobody connected to must close itself")
	}
}
