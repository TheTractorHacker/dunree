package posture

import "testing"

func TestExposureChecksWarnAboutOpenDefaults(t *testing.T) {
	ids := map[string]bool{"exposure.cert_names": true, "exposure.static_server": true, "ops.log_limit": true}
	open := &Facts{Tools: &ToolFacts{ExposedCertNames: []string{"a.example"}, StaticOpen: true, StaticListing: true, LogUnlimited: true}}
	safe := &Facts{Tools: &ToolFacts{}}
	seen := 0
	for _, c := range builtinChecks() {
		if !ids[c.ID] {
			continue
		}
		seen++
		if got := c.Run(open); got.Status != StatusWarn {
			t.Errorf("%s open: %v", c.ID, got.Status)
		}
		if got := c.Run(safe); got.Status == StatusWarn {
			t.Errorf("%s safe: %v", c.ID, got.Status)
		}
	}
	if seen != len(ids) {
		t.Fatalf("found %d checks", seen)
	}
}
