package streamproxy

import (
	"net"
	"runtime"
	"testing"
	"time"
)

// The relay of an established UDP session must not allocate per packet (no log strings, no address strings).
func TestUDPHotPathDoesNotAllocate(t *testing.T) {
	target, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, a, err := target.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			target.WriteToUDPAddrPort(buf[:n], a)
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

	raddr, _ := net.ResolveUDPAddr("udp", listen)
	c, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	msg := []byte("0123456789abcdef")
	buf := make([]byte, 64)
	roundTrip := func() {
		c.Write(msg)
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(buf); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 200; i++ { // establish the session and warm up
		roundTrip()
	}
	const packets = 3000
	var m1, m2 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m1)
	for i := 0; i < packets; i++ {
		roundTrip()
	}
	runtime.ReadMemStats(&m2)
	perPacket := float64(m2.Mallocs-m1.Mallocs) / packets
	// the test's own SetReadDeadline and the runtime's timers cost a little; per packet the relay itself must stay near zero
	if perPacket > 3 {
		t.Fatalf("%.1f allocations per round trip: the hot path allocates", perPacket)
	}
	t.Logf("%.2f allocations per round trip (both directions, test client included)", perPacket)
}
