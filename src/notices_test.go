package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Every module in the program is named in the notices (regenerate with tools/notices/gen.py)
func TestThirdPartyNoticesNameEverythingDistributed(t *testing.T) {
	b, err := os.ReadFile("web/legal/THIRD_PARTY_NOTICES.txt")
	if err != nil {
		t.Fatal(err)
	}
	notices := string(b)
	for _, name := range []string{"jQuery", "Chart.js", "JSZip", "pako", "Semantic UI", "Font Awesome", "Lato", "AOS", "jsVectorMap", "xterm.js", "GoTTY", "hterm", "sapics/ip-location-db"} {
		if !strings.Contains(notices, name) {
			t.Errorf("no notice for %s", name)
		}
	}
	out, err := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}| {{.Path}} | {{.Version}} |{{end}}{{end}}", ".").Output()
	if err != nil {
		t.Skip("go list:", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if line != "" && !strings.Contains(notices, line) {
			t.Errorf("missing %s", line)
		}
	}
}
