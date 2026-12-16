package statistic

import (
	"testing"
	"time"
)

func TestRollingHoursCrossesMidnight(t *testing.T) {
	loc := time.FixedZone("x", 0)
	now := time.Date(2026, 12, 16, 2, 30, 0, 0, loc)
	var today, yesterday hourlyDay
	for i := 0; i < 24; i++ {
		today.total[i] = int64(100 + i)
		yesterday.total[i] = int64(200 + i)
		yesterday.errors[i] = 1
	}
	got := rollingHours(now, 24, today, yesterday)
	if len(got) != 24 {
		t.Fatalf("len %d", len(got))
	}
	// the last three hours are today's 00:00, 01:00, 02:00; the first is yesterday's 03:00
	if got[23].Total != 102 || got[22].Total != 101 || got[21].Total != 100 {
		t.Fatalf("today's hours wrong: %+v", got[21:])
	}
	if got[20].Total != 223 || got[0].Total != 203 || got[0].Errors != 1 {
		t.Fatalf("yesterday's hours wrong: %+v %+v", got[0], got[20])
	}
	for i := 1; i < 24; i++ {
		if got[i].Start-got[i-1].Start != 3600 {
			t.Fatalf("hours are not one hour apart at %d", i)
		}
	}
}

func TestRollingHoursShortWindow(t *testing.T) {
	now := time.Date(2026, 12, 16, 15, 5, 0, 0, time.UTC)
	var today hourlyDay
	today.total[15], today.total[14] = 7, 5
	got := rollingHours(now, 2, today, hourlyDay{})
	if len(got) != 2 || got[0].Total != 5 || got[1].Total != 7 {
		t.Fatalf("%+v", got)
	}
}
