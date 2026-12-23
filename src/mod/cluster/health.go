package cluster

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/TheTractorHacker/dunree/mod/wirecompat"
)

// HealthPath is served by the proxy listeners before host routing.
// LegacyHealthPath is the path Zoraxy used: it is answered the same way, because load // legacy-compat
// balancers and keepalived scripts of existing installs probe it.
const (
	HealthPath       = wirecompat.PathPrefix + "/health"       // "/.dunree/health"
	LegacyHealthPath = wirecompat.LegacyPathPrefix + "/health" // "/.zoraxy/health"
)

// HealthEndpoint answers load balancer / keepalived probes. Everybody gets the
// status; version, uptime, router state and the number of active proxy endpoints
// only go to this machine, the local network or the allow list.
type HealthEndpoint struct {
	Version string
	Started time.Time

	mu       sync.RWMutex
	allow    []*net.IPNet
	disabled bool
	extra    func(r *http.Request) map[string]any
}

// SetExtra registers a function whose result is added to the health JSON
// under "vip" (floating IP facts). It returns nil when there is nothing to add.
func (h *HealthEndpoint) SetExtra(f func(r *http.Request) map[string]any) {
	h.mu.Lock()
	h.extra = f
	h.mu.Unlock()
}

// NewHealthEndpoint creates an endpoint that allows everyone.
func NewHealthEndpoint(version string) *HealthEndpoint {
	return &HealthEndpoint{Version: version, Started: time.Now()}
}

// Configure sets the optional allow-list (IPs or CIDRs) and the kill switch.
// An empty list allows all clients.
func (h *HealthEndpoint) Configure(allow []string, disabled bool) error {
	nets, err := ParseAllowList(allow)
	if err != nil {
		return err
	}
	h.mu.Lock()
	h.allow = nets
	h.disabled = disabled
	h.mu.Unlock()
	return nil
}

// ParseAllowList parses IPs and CIDRs.
func ParseAllowList(entries []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if !strings.Contains(e, "/") {
			ip := net.ParseIP(e)
			if ip == nil {
				return nil, &net.ParseError{Type: "IP address", Text: e}
			}
			if ip.To4() != nil {
				e += "/32"
			} else {
				e += "/128"
			}
		}
		_, n, err := net.ParseCIDR(e)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func (h *HealthEndpoint) allowed(remoteAddr string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if len(h.allow) == 0 {
		return true
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, n := range h.allow {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// IsHealthRequest reports whether the request targets the health path.
func IsHealthRequest(r *http.Request) bool {
	return r.URL != nil && wirecompat.IsPath(r.URL.Path, HealthPath)
}

// Serve writes the health response. running and endpoints come from the
// proxy router. It returns false (and writes nothing) if the endpoint is
// disabled, so the request falls through to normal routing.
func (h *HealthEndpoint) Serve(w http.ResponseWriter, r *http.Request, running bool, endpoints int) bool {
	h.mu.RLock()
	disabled := h.disabled
	h.mu.RUnlock()
	if disabled {
		return false
	}
	if !h.allowed(r.RemoteAddr) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return true
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return true
	}
	status, code := "ok", http.StatusOK
	if !running {
		status, code = "unavailable", http.StatusServiceUnavailable
	}
	doc := map[string]any{
		"status":          status,
		"version":         h.Version,
		"uptimeSeconds":   int64(time.Since(h.Started).Seconds()),
		"proxyRunning":    running,
		"activeEndpoints": endpoints,
	}
	h.mu.RLock()
	extra, listed := h.extra, len(h.allow) > 0
	h.mu.RUnlock()
	var vip map[string]any
	//A forwarded request comes from somebody else than the address it arrives from, such as this machine
	if extra != nil && (listed || !forwardedRequest(r)) {
		vip = extra(r) //answers the floating IP members and this machine only
	}
	if vip != nil {
		doc["vip"] = vip
	} else if !listed && !localClient(r) {
		//Anyone else learns only whether it is up: no version, uptime or number of sites
		doc = map[string]any{"status": status}
	}
	body, _ := json.Marshal(doc)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	if r.Method != http.MethodHead {
		w.Write(body)
	}
	return true
}

// forwardedRequest reports whether a proxy says it passed the request on for somebody
func forwardedRequest(r *http.Request) bool {
	for _, h := range []string{"X-Forwarded-For", "X-Real-Ip", "Forwarded", "Cf-Connecting-Ip", "True-Client-Ip", "Via"} {
		if len(r.Header.Values(h)) > 0 {
			return true
		}
	}
	return false
}

// localClient reports a probe from this machine or the local network itself: a private or loopback peer that
// is not relaying for somebody else. Such a client, and one on the allow list, gets the full answer.
func localClient(r *http.Request) bool {
	if forwardedRequest(r) {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast())
}
