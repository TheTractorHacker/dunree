package main

/*
	The rate limit new sites start with (Sites > Rate limit defaults). Off until an admin turns it
	on, and it never changes a site that already exists: that is what the bulk change is for.
*/

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy"
	"github.com/TheTractorHacker/dunree/mod/utils"
)

const rateLimitDefaultKey = "newSiteRateLimit" //table "settings"

type newSiteRateLimit struct {
	Enabled bool
	Rate    int64
	Burst   int64
	Mode    string //"" refuse, "slow" slow down
}

func storedNewSiteRateLimit() newSiteRateLimit {
	d := newSiteRateLimit{Rate: 50, Burst: 300, Mode: dynamicproxy.RateLimitModeSlow} //what the form shows before anything is saved
	if sysdb != nil && sysdb.KeyExists("settings", rateLimitDefaultKey) {
		var s newSiteRateLimit
		if sysdb.Read("settings", rateLimitDefaultKey, &s) == nil && s.Rate > 0 {
			return s
		}
	}
	return d
}

// applyNewSiteRateLimit fills in what the request to create a site did not say. A form that sends
// "rate=false" has decided, so nothing is turned on for it.
func applyNewSiteRateLimit(form map[string][]string, ep *dynamicproxy.ProxyEndpoint, d newSiteRateLimit) {
	if !d.Enabled {
		return
	}
	said := func(k string) bool { _, ok := form[k]; return ok }
	if !said("rate") {
		ep.RequireRateLimit, ep.RateLimit = true, d.Rate
	}
	if !ep.RequireRateLimit {
		return
	}
	if !said("rateburst") {
		ep.RateLimitBurst = d.Burst
	}
	if !said("ratemode") {
		ep.RateLimitMode = d.Mode
	}
}

// HandleRateLimitDefault reads (GET) or saves (POST enabled, rate, burst, mode) the default of new sites
func HandleRateLimitDefault(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		enabled, err := utils.PostBool(r, "enabled")
		if err != nil {
			utils.SendErrorResponse(w, "enabled must be true or false")
			return
		}
		rate, err := utils.PostInt(r, "rate")
		if err != nil || rate < 1 || rate > maxProxyRateLimit {
			utils.SendErrorResponse(w, "requests per second must be a whole number from 1 to 1000000")
			return
		}
		burst := 0
		if v, err := utils.PostPara(r, "burst"); err == nil {
			burst, err = strconv.Atoi(v)
			if err != nil || burst < 0 || burst > 10000000 {
				utils.SendErrorResponse(w, "burst must be a whole number from 0 to 10000000")
				return
			}
		}
		mode, _ := utils.PostPara(r, "mode")
		if mode != "" && mode != dynamicproxy.RateLimitModeSlow {
			utils.SendErrorResponse(w, "unknown mode")
			return
		}
		if sysdb == nil || sysdb.Write("settings", rateLimitDefaultKey, newSiteRateLimit{enabled, int64(rate), int64(burst), mode}) != nil {
			utils.SendErrorResponse(w, "unable to save the default rate limit")
			return
		}
	}
	js, _ := json.Marshal(storedNewSiteRateLimit())
	utils.SendJSONResponse(w, string(js))
}
