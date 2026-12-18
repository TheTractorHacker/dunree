package uptime

import "testing"

func TestDailyFromHours(t *testing.T) {
	const day = 86400
	base := int64(1_700_006_400) // a UTC midnight
	if base%day != 0 {
		t.Fatal("test base is not a UTC midnight")
	}
	got := DailyFromHours([]HourBucket{
		{Hour: base + 2*3600, Checks: 12, Up: 12, LatencySum: 1200, LatencyN: 12},
		{Hour: base + 3*3600, Checks: 12, Up: 6, LatencySum: 600, LatencyN: 6},
		{Hour: base + day + 3600, Checks: 12, Up: 0},
		{Hour: base - 3600, Checks: 12, Up: 12, LatencySum: 120, LatencyN: 12},
	})
	if len(got) != 3 {
		t.Fatalf("want 3 days, got %d: %+v", len(got), got)
	}
	if got[0].Day != base-day || got[1].Day != base || got[2].Day != base+day {
		t.Fatalf("days not midnight-aligned and sorted: %+v", got)
	}
	if got[1].Checks != 24 || got[1].Up != 18 || got[1].Latency != 100 {
		t.Fatalf("day sums wrong: %+v", got[1])
	}
	if got[2].Up != 0 || got[2].Latency != 0 {
		t.Fatalf("a day with no answers: %+v", got[2])
	}
}
