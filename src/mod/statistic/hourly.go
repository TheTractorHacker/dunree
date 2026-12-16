package statistic

import (
	"sync"
	"sync/atomic"
	"time"
)

// HourTotal is the number of requests Dunree counted in one clock hour
type HourTotal struct {
	Start  int64 `json:"t"`      // unix seconds at the start of the hour (local time)
	Total  int64 `json:"total"`  // requests counted in that hour (all sites)
	Errors int64 `json:"errors"` // of them, requests that ended in an error
}

type hourlyDay struct {
	key    string
	total  [24]int64
	errors [24]int64
}

var yesterdayHours struct {
	mu  sync.Mutex
	day hourlyDay
}

// hourlyOfSummary adds up the per-site hourly counters of a live summary
func hourlyOfSummary(ds *DailySummary) (d hourlyDay) {
	if ds == nil || ds.sites == nil {
		return d
	}
	ds.sites.m.Range(func(_, v interface{}) bool {
		s := v.(*SiteSummary)
		for i := 0; i < 24; i++ {
			d.total[i] += atomic.LoadInt64(&s.Hourly[i])
			d.errors[i] += atomic.LoadInt64(&s.HourlyE[i])
		}
		return true
	})
	return d
}

// hourlyOfExport adds up the per-site hourly counters of a saved day
func hourlyOfExport(e *DailySummaryExport) (d hourlyDay) {
	if e == nil {
		return d
	}
	for _, s := range e.Sites {
		if s == nil {
			continue
		}
		for i := 0; i < 24; i++ {
			if i < len(s.Hourly) {
				d.total[i] += s.Hourly[i]
			}
			if i < len(s.HourlyErrors) {
				d.errors[i] += s.HourlyErrors[i]
			}
		}
	}
	return d
}

// rollingHours lays the counters of today and of yesterday out as the last `n` clock hours, oldest first,
// the current (unfinished) hour last. Pure function: the clock and the two days are passed in.
func rollingHours(now time.Time, n int, today, yesterday hourlyDay) []HourTotal {
	loc := now.Location()
	y, m, d := now.Date()
	cur := time.Date(y, m, d, now.Hour(), 0, 0, 0, loc)
	out := make([]HourTotal, n)
	for i := 0; i < n; i++ {
		start := cur.Add(-time.Duration(n-1-i) * time.Hour)
		sy, sm, sd := start.Date()
		src := yesterday
		if sy == y && sm == m && sd == d {
			src = today
		}
		h := start.Hour()
		out[i] = HourTotal{Start: start.Unix(), Total: src.total[h], Errors: src.errors[h]}
	}
	return out
}

// HourlyTotals returns the requests Dunree counted per clock hour for the last `hours` hours (1..24), oldest first.
// Counters come from the per-site statistics, so a rule with statistics switched off is not in them.
func (c *Collector) HourlyTotals(now time.Time, hours int) []HourTotal {
	if hours < 1 {
		hours = 1
	}
	if hours > 24 {
		hours = 24
	}
	today := hourlyOfSummary(c.GetCurrentDailySummary())
	var yesterday hourlyDay
	// yesterday is needed only while the window reaches back over midnight
	if now.Hour()+1 < hours {
		key := summaryKeyOf(now.AddDate(0, 0, -1))
		yesterdayHours.mu.Lock()
		if yesterdayHours.day.key != key {
			var e DailySummaryExport
			if c.Option.Database != nil {
				c.Option.Database.Read("stats", key, &e)
			}
			yesterdayHours.day = hourlyOfExport(&e)
			yesterdayHours.day.key = key
		}
		yesterday = yesterdayHours.day
		yesterdayHours.mu.Unlock()
	}
	return rollingHours(now, hours, today, yesterday)
}
