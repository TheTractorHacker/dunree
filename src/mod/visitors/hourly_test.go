package visitors

import (
	"testing"
	"time"
)

func TestHourlyBucketsAndReasons(t *testing.T) {
	tr := New("", DefaultSettings())
	tr.Start()
	defer tr.Close()
	now := time.Now()
	for i := 0; i < 5; i++ {
		tr.Record(Event{Time: now, IP: "203.0.113.9", Host: "a.lan", Path: "/", Status: 200})
	}
	for i := 0; i < 3; i++ {
		tr.Record(Event{Time: now, IP: "203.0.113.9", Host: "a.lan", Path: "/x", Status: 403, Blocked: true, Reason: "waf"})
	}
	tr.Record(Event{Time: now.Add(-3 * time.Hour), IP: "198.51.100.7", Host: "b.lan", Path: "/", Status: 200})
	deadline := time.Now().Add(2 * time.Second)
	for tr.Stats().Recorded < 9 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	h := tr.Hourly(now.Unix(), 24)
	if len(h) != 24 {
		t.Fatalf("want 24 buckets, got %d", len(h))
	}
	last := h[23]
	if last.Hits != 8 || last.Blocked != 3 {
		t.Fatalf("this hour: hits %d blocked %d, want 8 and 3", last.Hits, last.Blocked)
	}
	var total uint64
	for _, b := range h {
		total += b.Hits
	}
	if total != 9 {
		t.Fatalf("total hits %d, want 9", total)
	}
	v, _ := tr.Get("203.0.113.9")
	if v == nil || v.Reasons["waf"] != 3 {
		t.Fatalf("reasons not counted: %+v", v)
	}
}

func TestHourlyBounded(t *testing.T) {
	tr := New("", DefaultSettings())
	base := int64(1_700_000_000)
	tr.mu.Lock()
	for i := 0; i < 500; i++ {
		tr.bumpHourLocked(base+int64(i)*3600, i%2 == 0, false)
	}
	n := len(tr.hourly)
	tr.mu.Unlock()
	if n > hourKeep {
		t.Fatalf("hourly list grew to %d (cap %d)", n, hourKeep)
	}
	if got := tr.Hourly(base+499*3600, 99); len(got) != hourKeep {
		t.Fatalf("hours clamp: got %d", len(got))
	}
	if s := sanitizeHours([]HourBucket{{Hour: 5, Hits: 1, Blocked: 2}, {Hour: 0}, {Hour: 7, Hits: 2}, {Hour: 7, Hits: 9}}); len(s) != 1 || s[0].Hour != 7 || s[0].Hits != 2 {
		t.Fatalf("sanitize: %+v", s)
	}
}
