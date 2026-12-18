package auth

import "testing"

// A viewer account sees the game server statistics but cannot add, change, start, stop or reset anything.
func TestViewerGameServerStatistics(t *testing.T) {
	allowed := []struct{ m, p string }{
		{"GET", "/api/streamprox/stats"},
		{"GET", "/api/streamprox/stats/summary"},
		{"GET", "/api/streamprox/game/presets"},
		{"GET", "/api/streamprox/config/list"},
	}
	for _, c := range allowed {
		if !ViewerAllowed(c.m, c.p) {
			t.Errorf("a viewer must be able to %s %s", c.m, c.p)
		}
	}
	denied := []struct{ m, p string }{
		{"POST", "/api/streamprox/game/add"},
		{"POST", "/api/streamprox/stats/reset"},
		{"POST", "/api/streamprox/config/add"},
		{"POST", "/api/streamprox/config/edit"},
		{"POST", "/api/streamprox/config/start"},
		{"POST", "/api/streamprox/config/stop"},
		{"POST", "/api/streamprox/config/delete"},
	}
	for _, c := range denied {
		if ViewerAllowed(c.m, c.p) {
			t.Errorf("a viewer must not %s %s", c.m, c.p)
		}
	}
}
