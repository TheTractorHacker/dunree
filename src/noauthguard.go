package main

import (
	"github.com/TheTractorHacker/dunree/mod/posture"
)

/*
	-noauth guard.

	With -noauth every client that can reach the management port is the administrator. That is acceptable for a
	listener that only this machine can reach, and for one that the admin allow-list (Security Center > Network
	exposure) limits to known addresses. Anywhere else it is refused at start, unless -noauth_unsafe_ok says the
	operator knows what they are doing (a lab, a test run, a network that is closed off some other way).
*/

// noauthRefusal returns the text to print when -noauth must not start, or "" when it may.
// port is the -port value, allowListActive tells whether the admin allow-list has entries, override is -noauth_unsafe_ok.
func noauthRefusal(port string, allowListActive, override bool) string {
	if _, loopback := posture.ParseListenAddr(port); loopback {
		return ""
	}
	if allowListActive || override {
		return ""
	}
	return "-noauth is set and the management interface (" + port + ") is reachable from other machines: anyone who can reach it would be the administrator, with no login. Dunree will not start like this. Fix it in one of three ways: remove -noauth and create an admin account; listen on this machine only (-port 127.0.0.1:8000); or switch the admin allow-list on (start once without -noauth, Security Center > Network exposure). If you really want it open (a closed lab network), add -noauth_unsafe_ok."
}
