package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The node UUID is not a secret (X-Forwarded-Server, mDNS, signed-in users see it): it must never be the input of
// a signing or encryption key. Keys come from the cluster secret or the per-install secret (mod/installkey).
func TestNodeUUIDIsNeverKeyMaterial(t *testing.T) {
	bad := regexp.MustCompile(`\[\]byte\(\s*(nodeUUID|displayUUID)\b|(SystemUUID|SessionSecret|SigningKey|SecretKey|AuthKey)\s*:\s*(nodeUUID|displayUUID)\b|NewCookieStore\(\s*\[\]byte\(\s*(nodeUUID|uuid)`)
	filepath.Walk(".", func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, _ := os.ReadFile(p)
		for i, line := range strings.Split(string(b), "\n") {
			if bad.MatchString(line) {
				t.Errorf("%s:%d uses the node UUID as key material: %s", p, i+1, strings.TrimSpace(line))
			}
		}
		return nil
	})
}
