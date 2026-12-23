package access

import (
	"fmt"
	"sync"
	"testing"
)

// Edits that overlap keep every entry, and requests may read while they happen (run with -race)
func TestOverlappingListEditsLoseNothing(t *testing.T) {
	c := &Controller{ProxyAccessRule: &sync.Map{}, Options: &Options{ConfigFolder: t.TempDir()}}
	r := &AccessRule{ID: "r", parent: c, BlackListIP: &map[string]string{}, WhiteListIP: &map[string]string{},
		BlackListContryCode: &map[string]string{}, WhiteListCountryCode: &map[string]string{}}
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			r.AddIPToBlackList(fmt.Sprintf("192.0.2.%d", i), "")
		}()
		go func() {
			defer wg.Done()
			r.ToggleBlacklist(true)
			r.IsBlacklisted("198.51.100.1")
			r.IsIPWhitelisted("198.51.100.1")
		}()
	}
	wg.Wait()
	if got := len(r.GetAllBlacklistedIp()); got != 100 {
		t.Fatalf("%d entries of 100", got)
	}
}
