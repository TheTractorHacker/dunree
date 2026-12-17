package streamproxy

import (
	"net"
	"testing"
	"time"
)

// A flood of spoofed sources must not open unlimited sockets: past the cap new clients are ignored, existing ones keep working.
func TestUDPSessionCap(t *testing.T) {
	old := maxUDPSessions.Load()
	maxUDPSessions.Store(3)
	defer maxUDPSessions.Store(old)

	target, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, a, err := target.ReadFromUDP(buf)
			if err != nil {
				return
			}
			target.WriteToUDP(buf[:n], a)
		}
	}()
	var a, b int64
	inst := &ProxyRelayInstance{Timeout: 30, aTobAccumulatedByteTransfer: &a, bToaAccumulatedByteTransfer: &b, parent: &Manager{Options: &Options{}}}
	probe, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	listen := probe.LocalAddr().String()
	probe.Close()
	stop := make(chan bool)
	go inst.ForwardUDP(listen, target.LocalAddr().String(), stop)
	defer func() { stop <- true }()
	time.Sleep(300 * time.Millisecond)

	var answered int
	var clients []net.Conn
	for i := 0; i < 6; i++ {
		c, err := net.Dial("udp", listen)
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, c)
		c.Write([]byte("hi"))
		c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		buf := make([]byte, 8)
		if n, err := c.Read(buf); err == nil && n == 2 {
			answered++
		}
	}
	for _, c := range clients {
		c.Close()
	}
	if answered != 3 {
		t.Fatalf("%d clients were served, want exactly the cap of 3", answered)
	}
}
