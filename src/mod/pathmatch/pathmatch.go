package pathmatch

import (
	"encoding/hex"
	"net/http"
	"net/url"
	"path"
	"strings"
)

/*
	pathmatch.go

	Shared request path matching for proxy path rules. Several rule types used to
	carry their own copy of this logic; they now share this one.
*/

// CleanRequestPath returns the decoded, lexically resolved path of a request
// target. The query string is dropped.
func CleanRequestPath(requestURI string) string {
	requestPath := requestURI
	if u, err := url.ParseRequestURI(requestURI); err == nil {
		requestPath = u.Path
	}
	return path.Clean("/" + requestPath)
}

func cleanPrefix(prefix string) string {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return ""
	}
	if !strings.HasPrefix(prefix, "/") {
		prefix = "/" + prefix
	}
	return CleanRequestPath(prefix)
}

// RequestPathWithinPrefix reports whether requestURI falls within prefix, comparing resolved paths on segment boundaries. An empty or whitespace-only prefix never matches.
func RequestPathWithinPrefix(requestURI string, prefix string) bool {
	return requestPathWithinPrefix(requestURI, prefix, false)
}

// RequestPathWithinPrefixFold is RequestPathWithinPrefix with case-insensitive comparison.
func RequestPathWithinPrefixFold(requestURI string, prefix string) bool {
	return requestPathWithinPrefix(requestURI, prefix, true)
}

func requestPathWithinPrefix(requestURI string, prefix string, ignoreCase bool) bool {
	cleanedPrefix := cleanPrefix(prefix)
	if cleanedPrefix == "" {
		return false
	}
	requestPath := CleanRequestPath(requestURI)
	if ignoreCase {
		//Fold both sides so the segment boundary check below stays case-insensitive
		requestPath = strings.ToLower(requestPath)
		cleanedPrefix = strings.ToLower(cleanedPrefix)
	}
	return requestPath == cleanedPrefix || strings.HasPrefix(requestPath, cleanedPrefix+"/")
}

// CanonicalWithinPrefix reports whether canonicalPath (a value returned by CanonicalPath, already decoded)
// falls within prefix on a segment boundary. Unlike RequestPathWithinPrefix it never parses its first
// argument again, so a decoded "?" or "#" in a path cannot be mistaken for a query string.
func CanonicalWithinPrefix(canonicalPath string, prefix string, ignoreCase bool) bool {
	cleanedPrefix := cleanPrefix(prefix)
	if cleanedPrefix == "" {
		return false
	}
	if ignoreCase {
		canonicalPath = strings.ToLower(canonicalPath)
		cleanedPrefix = strings.ToLower(cleanedPrefix)
	}
	return canonicalPath == cleanedPrefix || strings.HasPrefix(canonicalPath, cleanedPrefix+"/")
}

// PrefixIsRoot reports whether prefix resolves to the site root.
func PrefixIsRoot(prefix string) bool {
	return cleanPrefix(prefix) == "/"
}

// RequestTarget returns the raw request target for r.
func RequestTarget(r *http.Request) string {
	if r == nil {
		return "/"
	}
	if r.RequestURI != "" {
		return r.RequestURI
	}
	if r.URL != nil {
		return r.URL.RequestURI()
	}
	return "/"
}

// CanonicalPath returns the decoded and cleaned path of a request target if,
// and only if, the target is in canonical form. ok == false means "do not exempt".
func CanonicalPath(target string) (string, bool) {
	u, err := url.ParseRequestURI(target)
	if err != nil {
		return "", false
	}
	p := u.Path
	if p == "" || p[0] != '/' {
		return "", false
	}
	//An encoded separator, dot, semicolon or control byte in the raw path is read differently by
	//some upstreams than by the decoded comparison below ("%2f" for "/", "%5c" for "\", "%2e" for ".")
	rawPath := target
	if i := strings.IndexAny(rawPath, "?#"); i >= 0 {
		rawPath = rawPath[:i]
	}
	for i := 0; i < len(rawPath); i++ {
		if rawPath[i] != '%' {
			continue
		}
		if i+2 >= len(rawPath) {
			return "", false //truncated escape
		}
		b, err := hex.DecodeString(rawPath[i+1 : i+3])
		if err != nil {
			return "", false
		}
		switch c := b[0]; {
		case c < 0x20, c == 0x7f, c == '/', c == '\\', c == '.', c == ';', c == '%', c == '?', c == '#':
			return "", false
		}
		i += 2
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < 0x20 || c == 0x7f || c == '\\' || c == ';' || c == '%' || c == '?' || c == '#' {
			return "", false
		}
	}
	clean := path.Clean(p)
	trimmed := p
	if len(trimmed) > 1 {
		trimmed = strings.TrimSuffix(trimmed, "/")
	}
	if clean != trimmed {
		//dot segments or duplicate slashes were present
		return "", false
	}
	return clean, true
}

// StripPathParams returns the request target with the ";param" part of every path segment removed
// (and the path percent-decoded first, so "%3B" counts as well). Java servlet containers read paths
// that way, so a restrictive match (protected prefix, deny list) must also try this reading.
// The query string is dropped.
func StripPathParams(requestURI string) string {
	p := requestURI
	if u, err := url.ParseRequestURI(requestURI); err == nil {
		p = u.Path
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if j := strings.IndexByte(s, ';'); j >= 0 {
			segs[i] = s[:j]
		}
	}
	return strings.Join(segs, "/")
}
