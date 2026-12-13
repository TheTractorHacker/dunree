package cluster

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The rate limit exemptions live inside the proxy rule file, so the cluster sync carries them to the followers unchanged.
func TestSnapshotCarriesRateLimitExemptions(t *testing.T) {
	dir := t.TempDir()
	rule := `{"RootOrMatchingDomain":"nb.example.com","RequireRateLimit":true,"RateLimit":50,"RateLimitExempt":{"Entries":[{"Network":"100.64.0.0/10","Note":"vpn"}],"Paths":["/relay"],"SkipStreams":true}}`
	if err := os.MkdirAll(filepath.Join(dir, "proxy"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "proxy", "nb.config"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := CollectFiles(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	got := pathsOf(p)["proxy/nb.config"]
	if got != rule || !strings.Contains(got, `"SkipStreams":true`) {
		t.Fatalf("the exemptions did not travel with the rule: %q", got)
	}
}
