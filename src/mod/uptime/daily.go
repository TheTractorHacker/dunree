package uptime

import "sort"

// DayBucket is one UTC day of checks, for the 30 day bars on the Uptime page.
type DayBucket struct {
	Day     int64 `json:"day"`     // unix time of 00:00 UTC
	Checks  int   `json:"checks"`  // checks made
	Up      int   `json:"up"`      // checks that were answered the way a healthy site answers
	Latency int64 `json:"latency"` // average answer time in ms over the answered checks, 0 when none
}

// DailyFromHours folds hourly buckets into UTC days (oldest first). Pure function of its input.
func DailyFromHours(hours []HourBucket) []DayBucket {
	type acc struct {
		checks, up, latN int
		latSum           int64
	}
	days := map[int64]*acc{}
	for _, h := range hours {
		d := h.Hour - ((h.Hour%86400)+86400)%86400
		a := days[d]
		if a == nil {
			a = &acc{}
			days[d] = a
		}
		a.checks += h.Checks
		a.up += h.Up
		a.latSum += h.LatencySum
		a.latN += h.LatencyN
	}
	out := make([]DayBucket, 0, len(days))
	for d, a := range days {
		b := DayBucket{Day: d, Checks: a.checks, Up: a.up}
		if a.latN > 0 {
			b.Latency = a.latSum / int64(a.latN)
		}
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Day < out[j].Day })
	return out
}

// DailyHistory returns the day rollups of every monitored target for the last days days (1 to 90).
func (m *Monitor) DailyHistory(days int) map[string][]DayBucket {
	if days < 1 {
		days = 30
	}
	if days > 90 {
		days = 90
	}
	out := map[string][]DayBucket{}
	for id := range m.targetIDs() {
		out[id] = DailyFromHours(m.HourlyHistory(id, days))
	}
	return out
}
