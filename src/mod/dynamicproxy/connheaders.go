// Copyright (c) 2026 Foley IT. Part of Dunree, licensed under AGPL-3.0. This file is new in Dunree.

package dynamicproxy

import (
	"net/http"
	"strings"
)

/*
	connheaders.go

	A visitor may name headers in "Connection" to say they are meant for this hop only. They are removed as
	soon as the request arrives and the names are taken off the list. Left on the list, they would be applied
	again when the request is forwarded, after Dunree has added its own headers (who is signed in, the
	forwarded host), and the visitor could make the backend lose those.
*/

// connectionTokens are the Connection values that do not name a header to drop
var connectionTokens = map[string]bool{"close": true, "keep-alive": true, "upgrade": true, "te": true, "http2-settings": true}

func dropClientHopHeaders(r *http.Request) {
	lines := r.Header["Connection"]
	if len(lines) == 0 {
		return
	}
	kept, changed := []string{}, false
	for _, line := range lines {
		for _, token := range strings.Split(line, ",") {
			token = strings.TrimSpace(token)
			if token == "" {
				continue
			}
			if connectionTokens[strings.ToLower(token)] {
				kept = append(kept, token)
				continue
			}
			r.Header.Del(token)
			changed = true
		}
	}
	if !changed {
		return
	}
	if len(kept) == 0 {
		r.Header.Del("Connection")
		return
	}
	r.Header.Set("Connection", strings.Join(kept, ", "))
}
