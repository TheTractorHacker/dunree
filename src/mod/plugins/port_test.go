package plugins

import "testing"

// Plugins started close together have not begun to listen yet, so none of them
// may be given a port that another was just given.
func TestPortsHandedOutCloseTogetherDiffer(t *testing.T) {
	seen := map[int]bool{}
	for i := 0; i < rememberedPortsTested; i++ {
		port := getRandomPortNumber()
		if seen[port] {
			t.Fatalf("port %d was given out twice within %d starts", port, i+1)
		}
		seen[port] = true
	}
}

// Kept as a number of its own so that the test also builds, and fails, without the fix.
const rememberedPortsTested = 60
