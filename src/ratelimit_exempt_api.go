package main

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy"
	"github.com/TheTractorHacker/dunree/mod/utils"
)

/*
	ratelimit_exempt_api.go

	GET  /api/proxy/ratelimit/exempt?host=<site>   the exemption list, the visitors refused recently and the exempt counter
	POST /api/proxy/ratelimit/exempt               form: host, action = add | remove | paths | secret
	  add:    network (an address or a CIDR range), note, hours (0 or empty = permanent, at most 8760)
	  remove: network
	  paths:  paths (one per line or comma separated), skipstreams (true/false, optional). Replaces the path list.
	  secret: mode = generate | clear. generate returns the new secret ONCE in the answer.
	Also under /api/v1/proxy/ratelimit/exempt with a token (read scope for GET, read-write for POST).

	Nothing is added by itself: every change is an explicit request. The list is saved in the proxy rule, so it is
	copied by the cluster sync, the configuration history and the rule export (without the secret).
*/

var rateExemptMu sync.Mutex //one list change at a time (copy, change, replace)

type exemptView struct {
	Entries     []dynamicproxy.RateLimitExemptEntry `json:"entries"`
	Paths       []string                            `json:"paths"`
	SkipStreams bool                                `json:"skipStreams"`
	HasSecret   bool                                `json:"hasSecret"`
	Header      string                              `json:"header"`
}

type refusedView struct {
	dynamicproxy.RefusedVisitor
	Network string `json:"network,omitempty"` //the /24 (IPv4) or /64 (IPv6) the visitor sits in
}

func exemptViewOf(e *dynamicproxy.RateLimitExempt) exemptView {
	v := exemptView{Entries: []dynamicproxy.RateLimitExemptEntry{}, Paths: []string{}, Header: dynamicproxy.RateExemptHeader}
	if e == nil {
		return v
	}
	now := time.Now().Unix()
	for _, en := range e.Entries {
		if en.Expires == 0 || en.Expires > now {
			v.Entries = append(v.Entries, en)
		}
	}
	v.Paths = append(v.Paths, e.Paths...)
	v.SkipStreams, v.HasSecret = e.SkipStreams, e.Secret != ""
	return v
}

// surroundingNetwork is the /24 or /64 of an address
func surroundingNetwork(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	bits := 24
	if a.Is6() {
		bits = 64
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}

// changeRateExempt copies the rule, lets fn change its exemption list, and puts the new rule in place and on disk
func changeRateExempt(host string, fn func(cur *dynamicproxy.RateLimitExempt) (*dynamicproxy.RateLimitExempt, error)) error {
	rateExemptMu.Lock()
	defer rateExemptMu.Unlock()
	old, err := dynamicProxyRouter.LoadProxy(host)
	if err != nil {
		return err
	}
	updated := dynamicproxy.CopyEndpoint(old)
	nx, err := fn(dynamicproxy.CloneRateLimitExempt(updated.RateLimitExempt))
	if err != nil {
		return err
	}
	nx, err = dynamicproxy.NormalizeRateLimitExempt(nx, time.Now())
	if err != nil {
		return err
	}
	updated.RateLimitExempt = nx
	ready, err := dynamicProxyRouter.PrepareProxyRoute(updated)
	if err != nil {
		return err
	}
	old.Remove()
	dynamicProxyRouter.AddProxyRouteToRuntime(ready)
	return SaveReverseProxyConfig(updated)
}

// HandleRateLimitExempt serves the exemption list of a site
func HandleRateLimitExempt(w http.ResponseWriter, r *http.Request) {
	if dynamicProxyRouter == nil {
		utils.SendErrorResponse(w, "the proxy is not running")
		return
	}
	if r.Method == http.MethodPost {
		handleRateLimitExemptChange(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		utils.SendErrorResponse(w, "method not allowed")
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" {
		utils.SendErrorResponse(w, "host is required")
		return
	}
	ep, err := dynamicProxyRouter.LoadProxy(host)
	if err != nil || ep == nil {
		utils.SendErrorResponse(w, "site not found")
		return
	}
	now := time.Now()
	refused := []refusedView{}
	for _, v := range dynamicProxyRouter.RateLimitRefusedVisitors(ep.RootOrMatchingDomain) {
		if ep.RateLimitExempt.Covers(v.IP, now) {
			continue //already exempt
		}
		refused = append(refused, refusedView{v, surroundingNetwork(v.IP)})
		if len(refused) >= 50 {
			break
		}
	}
	out := map[string]interface{}{
		"host": ep.RootOrMatchingDomain, "now": now.Unix(), "enabled": ep.RequireRateLimit && ep.RateLimit > 0,
		"exempt": exemptViewOf(ep.RateLimitExempt), "refused": refused,
		"exemptRequests": dynamicProxyRouter.RateLimitExemptCount(ep.RootOrMatchingDomain),
		"maxEntries":     dynamicproxy.RateExemptMaxEntries, "maxPaths": dynamicproxy.RateExemptMaxPaths,
	}
	js, _ := json.Marshal(out)
	w.Header().Set("Cache-Control", "no-store")
	utils.SendJSONResponse(w, string(js))
}

func splitPathList(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == ',' || r == '\r' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func handleRateLimitExemptChange(w http.ResponseWriter, r *http.Request) {
	host, err := utils.PostPara(r, "host")
	if err != nil || strings.TrimSpace(host) == "" {
		utils.SendErrorResponse(w, "host is required")
		return
	}
	action, _ := utils.PostPara(r, "action")
	network, _ := utils.PostPara(r, "network")
	note, _ := utils.PostPara(r, "note")
	secret := ""
	var fn func(cur *dynamicproxy.RateLimitExempt) (*dynamicproxy.RateLimitExempt, error)
	switch action {
	case "add":
		hours := int64(0)
		if hs, _ := utils.PostPara(r, "hours"); strings.TrimSpace(hs) != "" {
			hours, err = strconv.ParseInt(strings.TrimSpace(hs), 10, 64)
			if err != nil || hours < 0 || hours > 8760 {
				utils.SendErrorResponse(w, "hours must be a number from 0 (always) to 8760")
				return
			}
		}
		now := time.Now()
		en := dynamicproxy.RateLimitExemptEntry{Network: strings.TrimSpace(network), Note: strings.TrimSpace(note), Added: now.Unix()}
		if hours > 0 {
			en.Expires = now.Add(time.Duration(hours) * time.Hour).Unix()
		}
		fn = func(cur *dynamicproxy.RateLimitExempt) (*dynamicproxy.RateLimitExempt, error) {
			if cur == nil {
				cur = &dynamicproxy.RateLimitExempt{}
			}
			cur.Entries = append(cur.Entries, en)
			return cur, nil
		}
	case "remove":
		want := strings.TrimSpace(network)
		fn = func(cur *dynamicproxy.RateLimitExempt) (*dynamicproxy.RateLimitExempt, error) {
			if cur == nil {
				return nil, nil
			}
			kept := cur.Entries[:0]
			for _, en := range cur.Entries {
				if en.Network != want {
					kept = append(kept, en)
				}
			}
			cur.Entries = kept
			return cur, nil
		}
	case "paths":
		raw, _ := utils.PostPara(r, "paths")
		paths := splitPathList(raw)
		hasStreams := formHas(r, "skipstreams")
		streams := postBoolOr(r, "skipstreams", false)
		fn = func(cur *dynamicproxy.RateLimitExempt) (*dynamicproxy.RateLimitExempt, error) {
			if cur == nil {
				cur = &dynamicproxy.RateLimitExempt{}
			}
			cur.Paths = paths
			if hasStreams {
				cur.SkipStreams = streams
			}
			return cur, nil
		}
	case "secret":
		mode, _ := utils.PostPara(r, "mode")
		if mode != "generate" && mode != "clear" {
			utils.SendErrorResponse(w, "mode must be generate or clear")
			return
		}
		if mode == "generate" {
			secret = dynamicproxy.NewRateExemptSecret()
		}
		fn = func(cur *dynamicproxy.RateLimitExempt) (*dynamicproxy.RateLimitExempt, error) {
			if cur == nil {
				cur = &dynamicproxy.RateLimitExempt{}
			}
			cur.Secret = secret
			return cur, nil
		}
	default:
		utils.SendErrorResponse(w, "action must be add, remove, paths or secret")
		return
	}
	if err := changeRateExempt(strings.TrimSpace(host), fn); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	if secret != "" {
		js, _ := json.Marshal(map[string]string{"secret": secret, "header": dynamicproxy.RateExemptHeader})
		w.Header().Set("Cache-Control", "no-store")
		utils.SendJSONResponse(w, string(js))
		return
	}
	utils.SendOK(w)
}
