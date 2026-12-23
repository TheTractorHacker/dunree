package sshprox

import (
	"net"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/destguard"
)

func TestInstance_Destroy(t *testing.T) {
	manager := NewSSHProxyManager()
	instance, err := manager.NewSSHProxy("/tmp")
	if err != nil {
		t.Fatalf("Failed to create new SSH proxy: %v", err)
	}

	instance.Destroy()

	if len(manager.Instances) != 0 {
		t.Errorf("Expected Instances to be empty, got %d", len(manager.Instances))
	}
}

func TestInstance_ValidateUsernameAndRemoteAddr(t *testing.T) {
	tests := []struct {
		username    string
		remoteAddr  string
		expectError bool
	}{
		{"validuser", "127.0.0.1", false},
		{"valid.user", "example.com", false},
		{"; bash ;", "example.com", true},
		{"valid-user", "example.com", false},
		{"invalid user", "127.0.0.1", true},
		{"validuser", "invalid address", true},
		{"invalid@user", "127.0.0.1", true},
		{"validuser", "invalid@address", true},
		{"injection; rm -rf /", "127.0.0.1", true},
		{"validuser", "127.0.0.1; rm -rf /", true},
		{"$(reboot)", "127.0.0.1", true},
		{"validuser", "$(reboot)", true},
		{"validuser", "127.0.0.1; $(reboot)", true},
		{"validuser", "127.0.0.1 | ls", true},
		{"validuser", "127.0.0.1 & ls", true},
		{"validuser", "127.0.0.1 && ls", true},
		{"validuser", "127.0.0.1 |& ls", true},
		{"validuser", "127.0.0.1 ; ls", true},
		{"validuser", "2001:0db8:85a3:0000:0000:8a2e:0370:7334", false},
		{"validuser", "2001:db8::ff00:42:8329", false},
		{"validuser", "2001:db8:0:1234:0:567:8:1", false},
		{"validuser", "2001:db8::1234:0:567:8:1", false},
		{"validuser", "2001:db8:0:0:0:0:2:1", false},
		{"validuser", "2001:db8::2:1", false},
		{"validuser", "2001:db8:0:0:8:800:200c:417a", false},
		{"validuser", "2001:db8::8:800:200c:417a", false},
		{"validuser", "2001:db8:0:0:8:800:200c:417a; rm -rf /", true},
		{"validuser", "2001:db8::8:800:200c:417a; rm -rf /", true},
	}

	for _, test := range tests {
		err := ValidateUsernameAndRemoteAddr(test.username, test.remoteAddr)
		if test.expectError && err == nil {
			t.Errorf("Expected error for username %s and remoteAddr %s, but got none", test.username, test.remoteAddr)
		}
		if !test.expectError && err != nil {
			t.Errorf("Did not expect error for username %s and remoteAddr %s, but got %v", test.username, test.remoteAddr, err)
		}
	}
}

func TestIsSSHConnectableHonoursDestinationGuard(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback")
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("SSH-2.0-test\r\n"))
			c.Read(make([]byte, 64))
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	if !IsSSHConnectable("127.0.0.1", port) {
		t.Fatal("unrestricted probe failed")
	}
	g, _ := destguard.New(nil)
	g.Set(destguard.Settings{RestrictTools: true})
	destguard.SetDefault(g)
	defer destguard.SetDefault(nil)
	if IsSSHConnectable("127.0.0.1", port) {
		t.Fatal("loopback ssh probe allowed with the restriction on")
	}
	if IsSSHConnectable("169.254.169.254", 22) {
		t.Fatal("metadata address probed")
	}
}

func TestValidateRefusesOptionInjection(t *testing.T) {
	bad := []struct{ user, host string }{
		{"-F", "example.com"},
		{"-oProxyCommand=touch_x", "example.com"},
		{"-o", "127.0.0.1"},
		{"user", "-oProxyCommand=touch_x"},
		{"user", "-F"},
		{"user", "-"},
		{"user", "exa\tmple.com"},
		{"user", "example.com\n"},
		{"us\ner", "example.com"},
		{"user\x00", "example.com"},
		{"user", "example.com\x1b"},
		{"user", " example.com"},
		{"user ", "example.com"},
	}
	for _, c := range bad {
		if err := ValidateUsernameAndRemoteAddr(c.user, c.host); err == nil {
			t.Errorf("%q@%q must be refused", c.user, c.host)
		}
	}
	// a dash inside a name is fine
	if err := ValidateUsernameAndRemoteAddr("deploy-bot", "my-host.example.com"); err != nil {
		t.Errorf("dashes inside a name are fine: %v", err)
	}
}

func TestSSHCommandIsAnArgvWithDoubleDashBeforeTheTarget(t *testing.T) {
	got := sshCommandArgs("user@host", 2222, "host", "")
	want := []string{"ssh", "-t", "-p", "2222", "--", "user@host"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	for _, a := range got {
		if a == "bash" || a == "-c" {
			t.Fatalf("no shell may be involved: %v", got)
		}
	}
}
