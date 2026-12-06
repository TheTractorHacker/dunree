package main

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/TheTractorHacker/dunree/mod/utils"
)

/*
	ratelimit_analytics_api.go

	GET /api/proxy/ratelimit/analytics?host=<site>   (admin session, and /api/v1/proxy/ratelimit/analytics with a token)

	Read only: the burst traffic of one site as measured by its rate limiter (mod/dynamicproxy/ratelimit_burst.go).
	A GET never changes anything, so it works on a follower too (a follower measures its own traffic).
*/

// HandleRateLimitAnalytics serves the burst analytics of one site
func HandleRateLimitAnalytics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		utils.SendErrorResponse(w, "method not allowed")
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" {
		utils.SendErrorResponse(w, "host is required")
		return
	}
	if dynamicProxyRouter == nil {
		utils.SendErrorResponse(w, "the proxy is not running")
		return
	}
	res, ok := dynamicProxyRouter.RateLimitBurstAnalytics(host)
	if !ok {
		utils.SendErrorResponse(w, "site not found")
		return
	}
	js, _ := json.Marshal(res)
	w.Header().Set("Cache-Control", "no-store")
	utils.SendJSONResponse(w, string(js))
}
