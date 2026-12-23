package dynamicproxy

import (
	"net/http"
	"strings"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy/loadbalance"
)

/*
	".." behind a base path

	A target such as server:8080/public only offers what is below /public. A
	request path with a ".." segment, written plainly or encoded, would be
	resolved by the backend and could climb out of it, so it is refused. Browsers
	resolve such segments themselves and never send them.
*/

// hasParentSegment looks at a decoded path. "\" counts as "/" and ";..." path parameters are
// ignored, the way some backends read them
func hasParentSegment(path string) bool {
	for _, segment := range strings.FieldsFunc(path, func(c rune) bool { return c == '/' || c == '\\' }) {
		name, _, _ := strings.Cut(segment, ";")
		if name == ".." {
			return true
		}
	}
	return false
}

// hasBasePath reports whether a target address carries a path below which requests are served
func hasBasePath(target string) bool {
	if _, rest, found := strings.Cut(target, "://"); found {
		target = rest
	}
	_, path, _ := strings.Cut(target, "/")
	return strings.Trim(path, "/") != ""
}

func anyHasBasePath(upstreams []*loadbalance.Upstream) bool {
	for _, u := range upstreams {
		if u != nil && !u.IsUnix() && hasBasePath(u.OriginIpOrDomain) {
			return true
		}
	}
	return false
}

func refuseParentSegment(w http.ResponseWriter) {
	http.Error(w, `400 - Bad Request: ".." is not allowed in this address`, http.StatusBadRequest)
}
