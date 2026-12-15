package main

import "testing"

func TestNoauthRefusal(t *testing.T) {
	cases := []struct {
		port        string
		allow, over bool
		refused     bool
	}{
		{":8000", false, false, true},
		{"0.0.0.0:8000", false, false, true},
		{"8000", false, false, true},
		{"10.1.0.25:8000", false, false, true},
		{"127.0.0.1:8000", false, false, false},
		{"localhost:8000", false, false, false},
		{"[::1]:8000", false, false, false},
		{":8000", true, false, false},
		{":8000", false, true, false},
		{"", false, false, true},
	}
	for _, c := range cases {
		got := noauthRefusal(c.port, c.allow, c.over) != ""
		if got != c.refused {
			t.Errorf("port %q allow=%v override=%v: refused=%v, want %v", c.port, c.allow, c.over, got, c.refused)
		}
	}
}
