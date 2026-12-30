package statistic

import (
	"testing"
	"time"
)

func TestSiteHourCounters(t *testing.T) {
	c := &Collector{Option: &CollectorOption{}}
	ds := &DailySummary{sites: &siteTable{}}
	c.DailySummary = ds
	now := time.Now()
	for _, r := range []RequestInfo{{Site: "a.example.com", Succ: true, StatusCode: 200}, {Site: "a.example.com", StatusCode: 429, Blocked: true}, {Site: "a.example.com", StatusCode: 502}} {
		r := r
		c.recordSite(ds, &r, "192.0.2.1", "", "", now)
	}
	got := c.SiteLast24("a.example.com", now)
	if got != (SiteWindow{Requests: 3, Refused: 1, ServerErrors: 1}) {
		t.Fatalf("got %+v", got)
	}
	if got := c.SiteLast24("other.example.com", now); got != (SiteWindow{}) {
		t.Fatalf("unknown site: %+v", got)
	}

	// a day saved by an older version has no detail: say so, also after it is saved again
	old := siteSummaryFromExport(&SiteSummaryExport{TotalRequest: 5, Hourly: []int64{5}})
	if !old.export().NoHourDetail {
		t.Fatal("old data not marked as partial")
	}
}
