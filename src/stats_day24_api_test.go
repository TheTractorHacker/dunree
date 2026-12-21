package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestStatsDay24NoCollector(t *testing.T) {
	old := statisticCollector
	statisticCollector = nil
	defer func() { statisticCollector = old }()

	rec := httptest.NewRecorder()
	HandleStatsDay24(rec, httptest.NewRequest(http.MethodGet, "/api/stats/day24", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var got day24Reply
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if got.Hours == nil || len(got.Hours) != 0 {
		t.Fatalf("expected an empty, non-null hours list, got %#v", got.Hours)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("the chart must not be cached")
	}
}

func TestStatsDay24RejectsWrites(t *testing.T) {
	rec := httptest.NewRecorder()
	HandleStatsDay24(rec, httptest.NewRequest(http.MethodPost, "/api/stats/day24", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST answered %d", rec.Code)
	}
}

func TestBuildDay24HasNoStaleBlocked(t *testing.T) {
	old := statisticCollector
	statisticCollector = nil
	defer func() { statisticCollector = old }()
	if r := buildDay24(time.Now()); r.TotalBlocked != 0 || r.TotalServed != 0 {
		t.Fatalf("totals should be zero without a collector: %#v", r)
	}
}

func TestStatsDay24SevenDays(t *testing.T) {
	old := statisticCollector
	statisticCollector = nil
	defer func() { statisticCollector = old }()

	rec := httptest.NewRecorder()
	HandleStatsDay24(rec, httptest.NewRequest(http.MethodGet, "/api/stats/day24?days=7", nil))
	var got day24Reply
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if got.Span != "days" || got.Hours == nil {
		t.Fatalf("expected a day-span reply with a non-null list, got %#v", got)
	}
}
