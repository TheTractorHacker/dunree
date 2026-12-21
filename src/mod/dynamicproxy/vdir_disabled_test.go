package dynamicproxy

import "testing"

func TestDisabledVirtualDirectoryIsSkipped(t *testing.T) {
	ep := &ProxyEndpoint{VirtualDirectories: []*VirtualDirectoryEndpoint{
		{MatchingPath: "/files/"},
		{MatchingPath: "/files/img/", Disabled: true},
	}}
	got := ep.GetVirtualDirectoryHandlerFromRequestURI("/files/img/a.png")
	if got == nil || got.MatchingPath != "/files/" {
		t.Fatalf("a switched off path must leave the request to the shorter one, got %+v", got)
	}
	ep.VirtualDirectories[0].Disabled = true
	if got := ep.GetVirtualDirectoryHandlerFromRequestURI("/files/x"); got != nil {
		t.Fatalf("every path off: the site's own server answers, got %+v", got)
	}
}
