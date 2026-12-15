package main

import "testing"

func TestIsolatedPluginUIOnForNewInstall(t *testing.T) {
	cases := []struct {
		admin   string
		docker  bool
		inbound int
		want    bool
	}{
		{":8000", false, 443, true},
		{":3000", false, 443, true},
		{"127.0.0.1:8000", false, 443, true},
		{":8000", true, 443, false},   // Docker: the next port is not published
		{":8000", false, 8001, false}, // the proxy's own port
		{"nonsense", false, 443, false},
		{":65535", false, 443, false},
	}
	for _, c := range cases {
		if got := isolatedPluginUIOnForNewInstall(c.admin, c.docker, c.inbound); got != c.want {
			t.Errorf("%+v: got %v", c, got)
		}
	}
}
