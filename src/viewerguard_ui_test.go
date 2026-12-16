package main

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The admin UI answers admin-only requests of a read-only account itself (script/uxkit.js, VIEWER_DENIED*), so the lists there
// must say the same as the server's (mod/auth/router.go).
func TestViewerGuardListsMatchServer(t *testing.T) {
	gosrc, err := os.ReadFile("mod/auth/router.go")
	if err != nil {
		t.Fatal(err)
	}
	jssrc, err := os.ReadFile("web/script/uxkit.js")
	if err != nil {
		t.Fatal(err)
	}
	quoted := regexp.MustCompile(`"(/[^"]+)"`)
	block := func(src, start, end string) []string {
		i := strings.Index(src, start)
		if i < 0 {
			t.Fatalf("%q not found", start)
		}
		rest := src[i:]
		j := strings.Index(rest, end)
		if j < 0 {
			t.Fatalf("%q not found after %q", end, start)
		}
		var out []string
		for _, m := range quoted.FindAllStringSubmatch(rest[:j], -1) {
			out = append(out, m[1])
		}
		sort.Strings(out)
		return out
	}
	same := func(name string, a, b []string) {
		if strings.Join(a, "\n") != strings.Join(b, "\n") {
			t.Errorf("%s differ:\nserver: %v\nscript: %v", name, a, b)
		}
	}
	same("prefix lists", block(string(gosrc), "var viewerDeniedPrefixes = []string{", "\n}"), block(string(jssrc), "var VIEWER_DENIED = [", "];"))
	same("exact lists", block(string(gosrc), "var viewerDeniedExact = map[string]bool{", "\n}"), block(string(jssrc), "var VIEWER_DENIED_EXACT = [", "];"))
}
