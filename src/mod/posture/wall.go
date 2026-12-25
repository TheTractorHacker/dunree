package posture

/*
	The protections wall of the Security Overview: eight tiles, one per protection, each with ONE state.

	The state is computed here, from the same check results that make up the score and the list of checks on the
	same page. The page never works a state out by itself, so the wall and the list cannot tell two stories
	(wall_test.go proves the rules for every combination of check results, and that every check id used here is a
	registered check).

	States:
	  on        every check of the tile that applies passes
	  watching  the protection runs but only observes (detection-only WAF, CrowdSec in log-only mode)
	  partial   it runs, but at least one of its checks warns, fails or cannot be determined
	  off       the protection is switched off completely (the main check fails, or says it is off)
	  unneeded  none of its checks applies yet (for example no site has been added)
	  unknown   Dunree could not read the state at all
*/

// WallState is the one word a wall tile shows
type WallState string

const (
	WallOn       WallState = "on"
	WallWatching WallState = "watching"
	WallPartial  WallState = "partial"
	WallOff      WallState = "off"
	WallUnneeded WallState = "unneeded"
	WallUnknown  WallState = "unknown"
)

// WallTile is one protection of the wall (the API shape)
type WallTile struct {
	Key    string    `json:"key"`
	Title  string    `json:"title"`
	Sub    string    `json:"sub"`
	State  WallState `json:"state"`
	Label  string    `json:"label"`  // the state in plain words
	Note   string    `json:"note"`   // why, in one sentence (the deciding fact)
	Checks []string  `json:"checks"` // ids of the checks this tile is built from (none for CrowdSec)
	Page   string    `json:"page"`   // menu tab that opens the setting
	Anchor string    `json:"anchor,omitempty"`
}

// CrowdSecWall is what the wall needs to know about CrowdSec (nil = it could not be read)
type CrowdSecWall struct {
	Enabled bool
	Enforce bool   // blocking (false: log only)
	Problem string // non-empty: it is on but not healthy (cannot reach the service, key refused)
}

type wallDef struct {
	key, title, sub string
	ids             []string // the first id is the main check: its failure, or its Off flag, means "off"
	crowdsec        bool
	page, anchor    string
}

// wallDefs lists the eight tiles in display order
var wallDefs = []wallDef{
	{key: "login", title: "Admin login", sub: "Who can open this panel", ids: []string{"admin.auth", "admin.tls", "admin.2fa", "admin.bind"}, page: "seccenter", anchor: "users"},
	{key: "https", title: "HTTPS", sub: "Encrypted, valid connections", ids: []string{"tls.enabled", "tls.https_redirect", "tls.hsts", "cert.expiry", "cert.coverage"}, page: "cert"},
	{key: "waf", title: "Firewall", sub: "Looks inside requests for attacks", ids: []string{"waf.active", "waf.blocking", "web.exploit_filter"}, page: "waf"},
	{key: "crowdsec", title: "CrowdSec", sub: "Shared list of known bad addresses", crowdsec: true, page: "seccenter", anchor: "crowdsec"},
	{key: "autoban", title: "Auto-ban", sub: "Bans clients that keep misbehaving", ids: []string{"abuse.autoban"}, page: "seccenter", anchor: "abuse"},
	{key: "bots", title: "Bot rules", sub: "Turns away scrapers and crawlers", ids: []string{"bots.rules"}, page: "seccenter", anchor: "bots"},
	{key: "rate", title: "Rate limits", sub: "Slows down floods from one address", ids: []string{"abuse.ratelimit"}, page: "httprp"},
	{key: "alerts", title: "Alerts", sub: "You hear about problems", ids: []string{"ops.notifications", "ops.backup"}, page: "seccenter", anchor: "overview"},
}

// WallCheckIDs lists every check id the wall reads (the test checks they are all registered)
func WallCheckIDs() []string {
	var out []string
	for _, d := range wallDefs {
		out = append(out, d.ids...)
	}
	return out
}

// wallLabels are the plain words of each state
var wallLabels = map[WallState]string{
	WallOn: "On", WallWatching: "Only watching", WallPartial: "Needs a look", WallOff: "Off", WallUnneeded: "Not needed yet", WallUnknown: "Could not check",
}

// BuildWall computes the eight tiles from the check results (and CrowdSec's own state)
func BuildWall(checks []CheckResult, cs *CrowdSecWall) []WallTile {
	byID := map[string]CheckResult{}
	for _, c := range checks {
		byID[c.ID] = c
	}
	out := make([]WallTile, 0, len(wallDefs))
	for _, d := range wallDefs {
		t := WallTile{Key: d.key, Title: d.title, Sub: d.sub, Checks: d.ids, Page: d.page, Anchor: d.anchor}
		if t.Checks == nil {
			t.Checks = []string{}
		}
		if d.crowdsec {
			t.State, t.Note = crowdsecWallState(cs)
		} else {
			t.State, t.Note = wallStateOf(d.ids, byID)
		}
		t.Label = wallLabels[t.State]
		out = append(out, t)
	}
	return out
}

func crowdsecWallState(cs *CrowdSecWall) (WallState, string) {
	switch {
	case cs == nil:
		return WallUnknown, "CrowdSec's state could not be read"
	case !cs.Enabled:
		return WallOff, "CrowdSec is not installed or not switched on"
	case cs.Problem != "":
		return WallPartial, cs.Problem
	case !cs.Enforce:
		return WallWatching, "It records what it would block but blocks nothing yet"
	}
	return WallOn, "Blocking addresses on the shared list"
}

// wallStateOf is the rule for a tile that is built from checks. The first id is the main check.
func wallStateOf(ids []string, byID map[string]CheckResult) (WallState, string) {
	var applicable []CheckResult
	for _, id := range ids {
		if c, ok := byID[id]; ok && c.Status != StatusNA {
			applicable = append(applicable, c)
		}
	}
	if len(applicable) == 0 {
		if len(byID) == 0 {
			return WallUnknown, "The checks have not run yet"
		}
		return WallUnneeded, "Nothing to protect until a site is added"
	}
	note := func(c CheckResult) string {
		if len(c.Evidence) > 0 {
			return c.Evidence[0]
		}
		return c.Title
	}
	if main, ok := byID[ids[0]]; ok && main.Status != StatusNA && (main.Status == StatusFail || main.Off) {
		return WallOff, note(main)
	}
	var fail, warn, unknown, watching *CheckResult
	for i := range applicable {
		c := &applicable[i]
		switch {
		case c.Status == StatusFail && fail == nil:
			fail = c
		case c.Status == StatusWarn && c.Watching && watching == nil:
			watching = c
		case c.Status == StatusWarn && warn == nil:
			warn = c
		case c.Status == StatusUnknown && unknown == nil:
			unknown = c
		}
	}
	switch {
	case fail != nil:
		return WallPartial, note(*fail)
	case warn != nil:
		return WallPartial, note(*warn)
	case watching != nil:
		return WallWatching, note(*watching)
	case unknown != nil:
		if allUnknown(applicable) {
			return WallUnknown, note(*unknown)
		}
		return WallPartial, note(*unknown)
	}
	return WallOn, "Every check of this protection passes"
}

func allUnknown(cs []CheckResult) bool {
	for _, c := range cs {
		if c.Status != StatusUnknown {
			return false
		}
	}
	return true
}
