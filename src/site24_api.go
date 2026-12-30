package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy"
	"github.com/TheTractorHacker/dunree/mod/utils"
)

/*
	The numbers and the one declaration behind the Overview tab of a site (web/script/siteoverview.js).

	GET  /api/stats/site24?host=<site>        requests, refused and server errors of the last 24 hours. Read only.
	POST /api/proxy/appSignIn rootname, own   "the app has its own sign-in page": what the admin told us about the
	                                          app. Dunree does not check it and it changes nothing about the traffic.
*/

type site24Reply struct {
	StatisticsOff     bool  `json:"statisticsOff"`     // this site is not counted
	RefusedNotCounted bool  `json:"refusedNotCounted"` // refused requests are left out of the statistics
	Requests          int64 `json:"requests"`
	Refused           int64 `json:"refused"`
	ServerErrors      int64 `json:"serverErrors"`
	Partial           bool  `json:"partial"` // part of the window has no refused / server error detail
}

func HandleSite24(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" || dynamicProxyRouter == nil || statisticCollector == nil {
		utils.SendErrorResponse(w, "host is required")
		return
	}
	ep, err := dynamicProxyRouter.LoadProxy(host)
	if err != nil {
		utils.SendErrorResponse(w, "site not found")
		return
	}
	got := statisticCollector.SiteLast24(ep.RootOrMatchingDomain, time.Now())
	js, _ := json.Marshal(site24Reply{
		StatisticsOff:     ep.DisableStatisticCollection,
		RefusedNotCounted: statisticCollector.ExcludesBlocked(),
		Requests:          got.Requests,
		Refused:           got.Refused,
		ServerErrors:      got.ServerErrors,
		Partial:           got.Partial,
	})
	w.Header().Set("Cache-Control", "no-store")
	utils.SendJSONResponse(w, string(js))
}

func HandleAppSignIn(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		utils.SendErrorResponse(w, "Method not supported")
		return
	}
	name, err := utils.PostPara(r, "rootname")
	if err != nil {
		utils.SendErrorResponse(w, "Target proxy rule not defined")
		return
	}
	own, err := utils.PostBool(r, "own")
	if err != nil {
		utils.SendErrorResponse(w, "own is required (true or false)")
		return
	}
	defer lockRuleEdits()()
	target, err := dynamicProxyRouter.LoadProxy(name)
	if err != nil {
		utils.SendErrorResponse(w, "Target proxy config not found or could not be loaded")
		return
	}
	next := dynamicproxy.CopyEndpoint(target)
	next.AppHasOwnSignIn = own
	ready, err := dynamicProxyRouter.PrepareProxyRoute(next)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	target.Remove()
	loadBalancer.ResetSessions()
	dynamicProxyRouter.AddProxyRouteToRuntime(ready)
	if err := SaveReverseProxyConfig(next); err != nil {
		utils.SendErrorResponse(w, "could not save the setting")
		return
	}
	utils.SendOK(w)
}
