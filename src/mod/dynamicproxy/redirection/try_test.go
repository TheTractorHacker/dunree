package redirection

import (
	"testing"
	"time"
)

func tryTable(t *testing.T) *RuleTable {
	t.Helper()
	tb, err := NewRuleTable(t.TempDir(), false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := tb.AddRedirectRule("old.lan/shop", "new.lan/store", true, 301, false, "all"); err != nil {
		t.Fatal(err)
	}
	if err := tb.AddRedirectRule("m.lan", "mobile.lan", false, 307, true, "mobile"); err != nil {
		t.Fatal(err)
	}
	return tb
}

func TestTryMatchesLikeTheHandler(t *testing.T) {
	tb := tryTable(t)
	r := tb.Try("https://old.lan/shop/item?x=1")
	if !r.Matched || r.Rule != "old.lan/shop" || r.StatusCode != 301 || r.Target != "http://new.lan/store/shop/item?x=1" {
		t.Fatalf("unexpected result %+v", r)
	}
	if r := tb.Try("old.lan/blog"); r.Matched || r.Note == "" {
		t.Fatalf("no rule should match, got %+v", r)
	}
	if r := tb.Try("m.lan"); !r.Matched || r.Device != "mobile" || r.Note == "" {
		t.Fatalf("device-limited rule must say so, got %+v", r)
	}
	if r := tb.Try("  "); r.Matched || r.Note == "" {
		t.Fatalf("empty input must explain itself, got %+v", r)
	}
}

func TestHitsCountAndSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	cfg := dir + "/redirect"
	tbl, err := NewRuleTable(cfg, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := tbl.AddRedirectRule("old.lan/docs", "wiki.lan/docs", true, 301, false, "all"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		tbl.hits.record("old.lan/docs")
	}
	if got := tbl.Hits7("old.lan/docs"); got != 3 {
		t.Fatalf("hits = %d, want 3", got)
	}
	tbl.FlushHits()
	again, _ := NewRuleTable(cfg, false, false, nil)
	if got := again.Hits7("old.lan/docs"); got != 3 {
		t.Fatalf("after a restart hits = %d, want 3", got)
	}
	// an old day does not count
	again.hits.days["old.lan/docs"][dayNumber(time.Now())-9] = 50
	if got := again.Hits7("old.lan/docs"); got != 3 {
		t.Fatalf("an old day counted: %d", got)
	}
	// editing the address keeps the count, deleting drops it
	if err := again.EditRedirectRule("old.lan/docs", "old.lan/guide", "wiki.lan/docs", true, 301, false, "all"); err != nil {
		t.Fatal(err)
	}
	if got := again.Hits7("old.lan/guide"); got != 3 {
		t.Fatalf("edit lost the count: %d", got)
	}
	again.DeleteRedirectRule("old.lan/guide")
	if got := again.Hits7("old.lan/guide"); got != 0 {
		t.Fatalf("delete kept the count: %d", got)
	}
}
