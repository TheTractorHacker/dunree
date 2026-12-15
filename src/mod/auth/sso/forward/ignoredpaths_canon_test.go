package forward

import "testing"

func TestIgnoredPathNeedsCanonicalPath(t *testing.T) {
	ar := &AuthRouter{options: &AuthRouterOptions{IgnoredPaths: []string{"/outpost.goauthentik.io"}}}
	for _, bad := range []string{"/outpost.goauthentik.io/..;/admin", "/outpost.goauthentik.io%2f..%2fadmin", `/outpost.goauthentik.io\..\admin`, "//outpost.goauthentik.io/x", "/outpost.goauthentik.io/%2e%2e/admin"} {
		if ar.IsIgnoredPath(bad) {
			t.Errorf("%q skipped forward auth", bad)
		}
	}
	if !ar.IsIgnoredPath("/outpost.goauthentik.io/start?rd=x") {
		t.Error("canonical path must still be ignored")
	}
}
