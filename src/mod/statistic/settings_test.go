package statistic

import "testing"

func TestStreamStatsSwitch(t *testing.T) {
	c, _ := newRetentionCollector(t)
	if !c.StreamStatsEnabled() {
		t.Fatal("stream statistics are on by default")
	}
	off := false
	s := DefaultSettings()
	s.StreamStats = &off
	if err := c.SetSettings(s); err != nil || c.StreamStatsEnabled() {
		t.Fatalf("switch off: %v enabled=%v", err, c.StreamStatsEnabled())
	}
	if g := c.GetSettings(); g.StreamStats == nil || *g.StreamStats {
		t.Fatal("the setting must round trip")
	}
	// settings that do not mention the switch turn it back on (a client that never heard of it)
	if err := c.SetSettings(DefaultSettings()); err != nil || !c.StreamStatsEnabled() {
		t.Fatal("unset means on")
	}
}
