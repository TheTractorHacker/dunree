package webserv

import (
	"net"
	"path/filepath"
	"testing"
	"time"
)

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	return p
}

// A client that sends half of its request headers and then stalls is disconnected.
func expectSlowHeaderCutOff(t *testing.T, addr string) {
	t.Helper()
	var c net.Conn
	var err error
	for i := 0; i < 50; i++ {
		if c, err = net.Dial("tcp", addr); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\nX-Slow: "))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 512)
	start := time.Now()
	_, err = c.Read(buf) // an error response or a closed connection, but not a timeout of our own
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("the server still waits for the headers after %s", time.Since(start))
	}
}

func shortHeaderTimeout(t *testing.T) {
	old := readHeaderTimeout
	readHeaderTimeout = 300 * time.Millisecond
	t.Cleanup(func() { readHeaderTimeout = old })
}

func TestStaticServerCutsOffSlowHeaders(t *testing.T) {
	shortHeaderTimeout(t)
	ws, _, _ := newTestWebDAV(t)
	ws.option.Port = freePort(t)
	ws.option.WebRoot = t.TempDir()
	if err := ws.Start(); err != nil {
		t.Fatal(err)
	}
	defer ws.Stop()
	expectSlowHeaderCutOff(t, "127.0.0.1:"+ws.option.Port)
}

func TestWebDAVServerCutsOffSlowHeaders(t *testing.T) {
	shortHeaderTimeout(t)
	_, wd, _ := newTestWebDAV(t)
	wd.options.WebRoot = filepath.Join(t.TempDir())
	port := freePort(t)
	if err := wd.Start(port); err != nil {
		t.Fatal(err)
	}
	defer wd.Stop()
	expectSlowHeaderCutOff(t, "127.0.0.1:"+port)
}
