package zorxauth

import (
	"net/http/httptest"
	"testing"
)

func TestScrubIdentityHeaders(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	for _, h := range []string{"X-Auth-Method", "Remote-User", "Remote-Name", "Remote-Email", "Remote-Groups"} {
		r.Header.Set(h, "forged")
	}
	r.Header.Set("X-Other", "keep")
	(&AuthRouter{}).ScrubIdentityHeaders(r)
	for _, h := range identityHeaders {
		if r.Header.Get(h) != "" {
			t.Errorf("%s survived", h)
		}
	}
	if r.Header.Get("X-Other") != "keep" {
		t.Error("unrelated header removed")
	}
	(*AuthRouter)(nil).ScrubIdentityHeaders(r) //nil receiver must not panic
}
