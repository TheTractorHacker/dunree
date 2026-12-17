package streamproxy

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestStatsMemoryIsBounded(t *testing.T) {
	s := newStreamStats()
	for i := 0; i < maxUniqueClients+500; i++ {
		s.open(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255))
		s.close()
	}
	snap := s.snapshot()
	if snap.UniqueClientsToday != maxUniqueClients || !snap.UniqueCapped {
		t.Fatalf("unique clients must stop at %d and say so: %d capped=%v", maxUniqueClients, snap.UniqueClientsToday, snap.UniqueCapped)
	}
	if len(s.top) > maxTopClients {
		t.Fatalf("top client table grew to %d", len(s.top))
	}
	if snap.TotalConnections != int64(maxUniqueClients+500) || snap.CurrentConnections != 0 {
		t.Fatalf("totals: %+v", snap)
	}
	if len(snap.TopClients) > topClientsShown {
		t.Fatalf("top clients shown: %d", len(snap.TopClients))
	}
}

func TestStatsTopClientsOrderAndDayRollover(t *testing.T) {
	s := newStreamStats()
	a := s.open("192.0.2.1")
	b := s.open("192.0.2.2")
	s.addIn(10, a)
	s.addOut(5, a)
	s.addIn(100, b)
	snap := s.snapshot()
	if snap.TopClients[0].IP != "192.0.2.2" || snap.TopClients[1].IP != "192.0.2.1" {
		t.Fatalf("order: %+v", snap.TopClients)
	}
	if snap.BytesIn != 110 || snap.BytesOut != 5 || snap.PeakConcurrent != 2 {
		t.Fatalf("totals: %+v", snap)
	}
	// yesterday's addresses are forgotten at the first connection of a new day, the totals stay
	s.mu.Lock()
	s.day = "2000-01-01"
	s.mu.Unlock()
	s.open("192.0.2.3")
	snap = s.snapshot()
	if snap.UniqueClientsToday != 1 || len(snap.TopClients) != 1 || snap.TotalConnections != 3 {
		t.Fatalf("after rollover: %+v", snap)
	}
	s.close()
	s.close()
	s.close()
	s.close() // never below zero
	if s.snapshot().CurrentConnections != 0 {
		t.Fatal("active went negative")
	}
}

func TestStatsSeriesIsARing(t *testing.T) {
	s := newStreamStats()
	now := time.Now()
	s.sample(now) // the first call only sets the baseline
	for i := 1; i <= seriesLen+10; i++ {
		s.addIn(1000, nil)
		s.sample(now.Add(time.Duration(i*sampleSeconds) * time.Second))
	}
	snap := s.snapshot()
	if len(snap.RateInSeries) != seriesLen || len(snap.RateOutSeries) != seriesLen {
		t.Fatalf("series length %d/%d", len(snap.RateInSeries), len(snap.RateOutSeries))
	}
	want := int64(1000 / sampleSeconds)
	for _, v := range snap.RateInSeries {
		if v != want {
			t.Fatalf("rate %d, want %d", v, want)
		}
	}
	if snap.RateIn != want || snap.RateOut != 0 {
		t.Fatalf("latest rates %d/%d", snap.RateIn, snap.RateOut)
	}
}

func TestStatsConcurrentUse(t *testing.T) {
	s := newStreamStats()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				cs := s.open(fmt.Sprintf("10.0.%d.%d", g, i%50))
				s.addIn(3, cs)
				s.addOut(2, cs)
				if i%25 == 0 {
					s.sample(time.Now())
					s.snapshot()
				}
				s.close()
			}
		}(g)
	}
	wg.Wait()
	snap := s.snapshot()
	if snap.TotalConnections != 4000 || snap.BytesIn != 12000 || snap.BytesOut != 8000 || snap.CurrentConnections != 0 {
		t.Fatalf("%+v", snap)
	}
}

func TestCleanText(t *testing.T) {
	cases := map[string]string{
		"§aGreen §lbold§r plain":    "Green bold plain",
		"line1\nline2\t  x":         "line1 line2 x",
		"a\x00b\x07c":               "abc",
		"‮evil":                     "evil",
		"<script>alert(1)</script>": "<script>alert(1)</script>", // kept as text; the page shows it as text, never as HTML
		"bad\xffutf8":               "badutf8",
	}
	for in, want := range cases {
		if got := cleanText(in, 200); got != want {
			t.Errorf("cleanText(%q) = %q, want %q", in, got, want)
		}
	}
}
