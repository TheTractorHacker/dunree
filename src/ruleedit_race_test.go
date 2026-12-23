package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The handlers that change a published proxy rule work on a copy of it, one after the other
func TestRuleEditHandlersWorkOnACopy(t *testing.T) {
	for file, funcs := range map[string][]string{
		"reverseproxy.go": {"ReverseProxyToggleRuleSet", "HandleCustomHeaderAdd", "HandleCustomHeaderRemove"},
		"upstreams.go":    {"ReverseProxyUpstreamAdd", "ReverseProxyUpstreamDelete", "ReverseProxyUpstreamUpdate"},
	} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, fn := range funcs {
			body := regexp.MustCompile(`(?s)\nfunc ` + fn + `\(.*?\n}\n`).FindString(string(src))
			if !strings.Contains(body, "defer lockRuleEdits()()") || !strings.Contains(body, ".EditCopy()") {
				t.Errorf("%s changes the published rule in place", fn)
			}
		}
	}
}
