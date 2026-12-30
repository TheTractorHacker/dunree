package statistic

import "time"

// SiteWindow is the traffic of one site over the last 24 clock hours (the current, unfinished hour included)
type SiteWindow struct {
	Requests     int64
	Refused      int64 //refused by Dunree itself (part of Requests)
	ServerErrors int64 //responses with status 500 and above
	Partial      bool  //part of the window was saved by an older version: Refused and ServerErrors can be too low
}

// SiteLast24 adds up the hourly counters of one site over the last 24 hours, from today and the saved yesterday
func (c *Collector) SiteLast24(site string, now time.Time) SiteWindow {
	var out SiteWindow
	key := truncateStatKey(site)
	today := c.GetSiteExport(key)
	var yesterday *SiteSummaryExport
	if c.Option.Database != nil {
		var day DailySummaryExport
		c.Option.Database.Read("stats", summaryKeyOf(now.AddDate(0, 0, -1)), &day)
		yesterday = day.Sites[key]
	}
	at := func(v []int64, h int) int64 {
		if h < len(v) {
			return v[h]
		}
		return 0
	}
	// hours 0..now of today, and the hours after it of yesterday: 24 in all
	add := func(e *SiteSummaryExport, from, to int) {
		if e == nil {
			return
		}
		seen := int64(0)
		for h := from; h <= to; h++ {
			seen += at(e.Hourly, h)
			out.Requests += at(e.Hourly, h)
			out.Refused += at(e.HourlyBlocked, h)
			out.ServerErrors += at(e.HourlyServerErrors, h)
		}
		if seen > 0 && (e.NoHourDetail || e.HourlyServerErrors == nil) {
			out.Partial = true
		}
	}
	add(today, 0, now.Hour())
	add(yesterday, now.Hour()+1, 23)
	return out
}
