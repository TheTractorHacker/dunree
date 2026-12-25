package sshprox

import "testing"

func TestThisMachineIsRecognisedHoweverItIsWritten(t *testing.T) {
	targets := []string{"127.0.0.1", "127.9.9.9", "0.0.0.0", "::", "::1", "::ffff:127.0.0.1", "localhost", "0.1.2.3"}
	for _, ip := range localInterfaceIPs() {
		if !ip.IsLinkLocalUnicast() {
			targets = append(targets, ip.String())
		}
	}
	for _, target := range targets {
		if !IsLoopbackIPOrDomain(target) {
			t.Errorf("%s is this machine", target)
		}
		if _, err := PinRemoteTarget(target, 22); err == nil {
			t.Errorf("%s must be refused as a web terminal target", target)
		}
	}
	got, err := PinRemoteTarget("192.0.2.7", 22)
	if err != nil || got != "192.0.2.7" {
		t.Errorf("a remote address stays allowed: %q %v", got, err)
	}
}

func TestUserAndHostAreStrictlyChecked(t *testing.T) {
	for _, bad := range [][2]string{{"", "host"}, {"-oProxyCommand=x", "host"}, {"root", "-F"}, {"a b", "host"}, {"root", "host;id"}, {"root", "host\n"}, {"a@b", "host"}, {"root", "$(id)"}} {
		if ValidateUsernameAndRemoteAddr(bad[0], bad[1]) == nil {
			t.Errorf("%q@%q accepted", bad[0], bad[1])
		}
	}
	for _, good := range [][2]string{{"root", "box.lan"}, {"pi.admin_1", "192.0.2.1"}, {"u", "2001:db8::1"}} {
		if err := ValidateUsernameAndRemoteAddr(good[0], good[1]); err != nil {
			t.Errorf("%q@%q refused: %v", good[0], good[1], err)
		}
	}
}
