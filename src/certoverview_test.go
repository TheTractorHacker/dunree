package main

import (
	"strings"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/acme"
)

func TestSplitCertError(t *testing.T) {
	r, d := splitCertError("acme: error: 400 connection\n\nHint: open port 80")
	if r != "open port 80" || d != "acme: error: 400 connection" {
		t.Fatalf("got %q / %q", r, d)
	}
	r, d = splitCertError(strings.Repeat("x", 5000))
	if r != "" || len(d) > certFailMsgMax+3 {
		t.Fatalf("long message not trimmed: %d", len(d))
	}
}

func TestCertFailuresBoundedAndCleared(t *testing.T) {
	certFailures.Lock()
	certFailures.m = map[string]certFailure{}
	certFailures.Unlock()
	for i := 0; i < certFailMax+20; i++ {
		recordCertEvent(acme.CertEvent{Type: acme.EventCertFailed, CertName: strings.Repeat("a", i%7+1) + string(rune('a'+i%26)) + string(rune('A'+i/26)), Error: "boom"})
	}
	certFailures.Lock()
	n := len(certFailures.m)
	certFailures.Unlock()
	if n > certFailMax {
		t.Fatalf("store grew to %d", n)
	}
	recordCertEvent(acme.CertEvent{Type: acme.EventCertFailed, CertName: "shop.lan", Error: "x"})
	recordCertEvent(acme.CertEvent{Type: acme.EventCertIssued, CertName: "shop.lan"})
	certFailures.Lock()
	_, still := certFailures.m["shop.lan"]
	certFailures.Unlock()
	if still {
		t.Fatal("failure not cleared after the certificate was issued")
	}
}
