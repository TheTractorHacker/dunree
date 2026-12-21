package main

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/TheTractorHacker/dunree/mod/blocklog"
	"github.com/TheTractorHacker/dunree/mod/utils"
)

/*
	GET /api/stats/day24 (add ?days=7 for one entry per day over the last 7 days, same shape plus span=days): requests served and blocked in each of the last 24 clock hours (oldest first, the
	current hour last). Drawn by the Home page as one line chart. Read only; viewers may call it.

	Served comes from the per-site statistics (so a rule with statistics switched off is not counted); blocked
	comes from the blocked-request log, which keeps the last 2000 refusals: when that log is full the blocked line
	can be too low, and "blockedPartial" says so. When blocked requests are counted in the statistics they are
	taken out of "served", so the two lines never count the same request twice.
*/

type day24Hour struct {
	T       int64 `json:"t"`
	Served  int64 `json:"served"`
	Blocked int64 `json:"blocked"`
	Errors  int64 `json:"errors"`
}

type day24Reply struct {
	Span           string      `json:"span,omitempty"` // "days" when each entry of Hours is one day (?days=7)
	Hours          []day24Hour `json:"hours"`
	TotalServed    int64       `json:"totalServed"`
	TotalBlocked   int64       `json:"totalBlocked"`
	BlockedPartial bool        `json:"blockedPartial"` // the blocked log is full: older refusals were dropped
	BlockedOff     bool        `json:"blockedOff"`     // the blocked log is switched off
}

func buildDay24(now time.Time) day24Reply {
	out := day24Reply{Hours: []day24Hour{}}
	if statisticCollector == nil {
		return out
	}
	hrs := statisticCollector.HourlyTotals(now, 24)
	blocked := map[int64]int64{}
	if blockLog != nil {
		s := blockLog.Summarize(blocklog.Filter{}, now)
		out.BlockedPartial = s.Truncated
		out.BlockedOff = !s.Enabled
		for _, b := range s.Hourly {
			blocked[b.Hour] = int64(b.N)
		}
	}
	counted := !statisticCollector.ExcludesBlocked() // blocked requests are inside the statistics totals
	for _, h := range hrs {
		b := blocked[h.Start]
		served := h.Total
		if counted {
			served -= b
		}
		if served < 0 {
			served = 0
		}
		out.Hours = append(out.Hours, day24Hour{T: h.Start, Served: served, Blocked: b, Errors: h.Errors})
		out.TotalServed += served
		out.TotalBlocked += b
	}
	return out
}

// buildDays: the same answer for the last n calendar days (oldest first, today last), one entry per day, from the saved daily summaries.
func buildDays(now time.Time, n int) day24Reply {
	out := day24Reply{Span: "days", Hours: []day24Hour{}}
	if statisticCollector == nil {
		return out
	}
	for i := n - 1; i >= 0; i-- {
		d := now.AddDate(0, 0, -i)
		var total, blocked, errs int64
		if i == 0 {
			e := statisticCollector.GetExportSummary()
			if e != nil {
				total, blocked, errs = e.TotalRequest, e.BlockedRequest, e.ErrorRequest
			}
		} else if sum := statisticCollector.LoadSummaryOfDay(d.Year(), d.Month(), d.Day()); sum != nil {
			total, blocked, errs = sum.TotalRequest, sum.BlockedRequest, sum.ErrorRequest
		}
		served := total
		if !statisticCollector.ExcludesBlocked() {
			served -= blocked
		}
		if served < 0 {
			served = 0
		}
		start := time.Date(d.Year(), d.Month(), d.Day(), 0, 0, 0, 0, d.Location()).Unix()
		out.Hours = append(out.Hours, day24Hour{T: start, Served: served, Blocked: blocked, Errors: errs})
		out.TotalServed += served
		out.TotalBlocked += blocked
	}
	return out
}

func HandleStatsDay24(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	reply := buildDay24(time.Now())
	if r.URL.Query().Get("days") == "7" {
		reply = buildDays(time.Now(), 7)
	}
	js, _ := json.Marshal(reply)
	w.Header().Set("Cache-Control", "no-store")
	utils.SendJSONResponse(w, string(js))
}
