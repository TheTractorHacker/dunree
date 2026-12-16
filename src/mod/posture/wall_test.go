package posture

import (
	"strings"
	"testing"
)

func wallCR(id string, st Status, off, watching bool) CheckResult {
	return CheckResult{ID: id, Title: id, Status: st, Off: off, Watching: watching, Evidence: []string{id + " " + string(st)}}
}

// every check id the wall reads must be a registered check, or a rename would silently empty a tile
func TestWallChecksAreRegistered(t *testing.T) {
	reg := map[string]bool{}
	for _, c := range Default.Checks() {
		reg[c.ID] = true
	}
	for _, id := range WallCheckIDs() {
		if !reg[id] {
			t.Errorf("the wall reads check %q, which is not registered", id)
		}
	}
}

// the wall and the list of checks cannot disagree: for EVERY combination of statuses of the checks of a tile
func TestWallNeverContradictsTheChecks(t *testing.T) {
	statuses := []Status{StatusOK, StatusWarn, StatusFail, StatusNA, StatusUnknown}
	for _, d := range wallDefs {
		if d.crowdsec {
			continue
		}
		n := len(d.ids)
		total := 1
		for i := 0; i < n; i++ {
			total *= len(statuses)
		}
		for combo := 0; combo < total; combo++ {
			byID := map[string]CheckResult{}
			x := combo
			var list []CheckResult
			for _, id := range d.ids {
				c := wallCR(id, statuses[x%len(statuses)], false, false)
				x /= len(statuses)
				byID[id] = c
				list = append(list, c)
			}
			st, _ := wallStateOf(d.ids, byID)
			anyBad, anyApplicable, mainFail := false, false, false
			for _, c := range list {
				if c.Status != StatusNA {
					anyApplicable = true
				}
				if c.Status == StatusWarn || c.Status == StatusFail || c.Status == StatusUnknown {
					anyBad = true
				}
			}
			mainFail = byID[d.ids[0]].Status == StatusFail
			switch st {
			case WallOn:
				if anyBad || !anyApplicable {
					t.Fatalf("%s %v: wall says On while a check is not ok", d.key, list)
				}
			case WallUnneeded:
				if anyApplicable {
					t.Fatalf("%s %v: wall says Not needed yet while a check applies", d.key, list)
				}
			case WallOff:
				if !mainFail {
					t.Fatalf("%s %v: wall says Off but the main check does not fail", d.key, list)
				}
			}
			if anyApplicable && !anyBad && st != WallOn {
				t.Fatalf("%s %v: every applicable check passes but the wall says %s", d.key, list, st)
			}
			if mainFail && st != WallOff {
				t.Fatalf("%s %v: the main check fails but the wall says %s", d.key, list, st)
			}
		}
	}
}

func TestWallWatchingAndOffFlags(t *testing.T) {
	// auto-ban switched off: the check warns with Off set, the wall says Off (never "only watching")
	by := map[string]CheckResult{"abuse.autoban": wallCR("abuse.autoban", StatusWarn, true, false)}
	if st, _ := wallStateOf([]string{"abuse.autoban"}, by); st != WallOff {
		t.Fatalf("auto-ban switched off must read Off, got %s", st)
	}
	// detection-only WAF: only watching
	by = map[string]CheckResult{"waf.active": wallCR("waf.active", StatusOK, false, false), "waf.blocking": wallCR("waf.blocking", StatusWarn, false, true)}
	if st, _ := wallStateOf([]string{"waf.active", "waf.blocking"}, by); st != WallWatching {
		t.Fatalf("detection-only WAF must read Only watching, got %s", st)
	}
	// watching never hides a real warning elsewhere in the same tile
	by["web.exploit_filter"] = wallCR("web.exploit_filter", StatusWarn, false, false)
	if st, _ := wallStateOf([]string{"waf.active", "waf.blocking", "web.exploit_filter"}, by); st != WallPartial {
		t.Fatalf("a plain warning beats watching, got %s", st)
	}
	// nothing ran yet
	if st, _ := wallStateOf([]string{"abuse.autoban"}, map[string]CheckResult{}); st != WallUnknown {
		t.Fatalf("no results at all must read unknown, got %s", st)
	}
}

func TestWallCrowdSec(t *testing.T) {
	cases := []struct {
		cs   *CrowdSecWall
		want WallState
	}{
		{nil, WallUnknown},
		{&CrowdSecWall{}, WallOff},
		{&CrowdSecWall{Enabled: true}, WallWatching},
		{&CrowdSecWall{Enabled: true, Enforce: true}, WallOn},
		{&CrowdSecWall{Enabled: true, Enforce: true, Problem: "cannot reach"}, WallPartial},
	}
	for _, c := range cases {
		if st, _ := crowdsecWallState(c.cs); st != c.want {
			t.Errorf("%+v: got %s want %s", c.cs, st, c.want)
		}
	}
}

// the real checks on a healthy snapshot and on a bare one: the wall agrees with each check of the tile
func TestWallAgreesWithTheRealChecks(t *testing.T) {
	for name, f := range map[string]*Facts{"healthy": healthy(), "bare": func() *Facts { x := healthy(); x.Abuse.Enabled = false; x.Bots.Enabled = false; x.Notify = &NotifyFacts{}; x.WAF.DefaultMode = "detection_only"; return x }()} {
		rep := Default.Evaluate(f)
		by := map[string]CheckResult{}
		for _, c := range rep.Checks {
			by[c.ID] = c
		}
		for _, tile := range BuildWall(rep.Checks, &CrowdSecWall{Enabled: true, Enforce: true}) {
			if tile.Key == "crowdsec" {
				continue
			}
			if tile.State == WallOn {
				for _, id := range tile.Checks {
					if c := by[id]; c.Status != StatusOK && c.Status != StatusNA {
						t.Errorf("%s: tile %s is On but check %s is %s", name, tile.Key, id, c.Status)
					}
				}
			}
			if tile.Label == "" || tile.Note == "" || strings.TrimSpace(tile.Title) == "" {
				t.Errorf("%s: tile %s has empty text: %+v", name, tile.Key, tile)
			}
		}
		if name == "bare" {
			for _, tile := range BuildWall(rep.Checks, nil) {
				if tile.Key == "autoban" && tile.State != WallOff {
					t.Errorf("auto-ban switched off must show Off, got %s", tile.State)
				}
			}
		}
	}
}
