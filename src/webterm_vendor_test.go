package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// The vendored terminal library is the released one: web/script/xterm/VERSION.txt records the checksums
func TestVendoredTerminalFilesMatchTheirChecksums(t *testing.T) {
	record, err := os.ReadFile("web/script/xterm/VERSION.txt")
	if err != nil {
		t.Fatal(err)
	}
	lines := regexp.MustCompile(`(?m)^([0-9a-f]{64})  (\S+?)\r?$`).FindAllStringSubmatch(string(record), -1)
	if len(lines) != 5 {
		t.Fatalf("%d checksums recorded, want 5", len(lines))
	}
	for _, l := range lines {
		b, err := os.ReadFile(filepath.Join("web/script/xterm", l[2]))
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != l[1] {
			t.Errorf("%s differs from the recorded release", l[2])
		}
	}
}
