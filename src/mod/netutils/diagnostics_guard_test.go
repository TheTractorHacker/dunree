package netutils

import (
	"net"
	"testing"
	"time"
)

func TestMetadataGuardedDialer(t *testing.T) {
	for _, addr := range []string{"169.254.169.254:80", "[fe80::1]:80", "100.100.100.200:80"} {
		c, err := MetadataGuardedDialer(2*time.Second).Dial("tcp", addr)
		if err == nil {
			c.Close()
			t.Errorf("connected to %s", addr)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback")
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Close()
		}
	}()
	c, err := MetadataGuardedDialer(2 * time.Second).Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("an ordinary address must still work: %v", err)
	}
	c.Close()
}
