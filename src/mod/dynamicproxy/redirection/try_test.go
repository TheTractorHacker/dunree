package redirection

import "testing"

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
