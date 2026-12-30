package main

import (
	"encoding/json"
	"net/http"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy"
	"github.com/TheTractorHacker/dunree/mod/utils"
)

/*
	ratelimit_local_api.go

	GET  /api/proxy/ratelimit/local   the option "Visitors on my own network skip rate limits", its counters and the plain
	                                  warnings the owner needs to see (see mod/dynamicproxy/locallimit.go)
	POST /api/proxy/ratelimit/local   form: enable (true/false), vpn and publicip (true/false, optional). Admin only (viewers are read only).
	Also under /api/v1/proxy/ratelimit/local with a token (read scope for GET, read-write for POST).

	Stored in settings/rateLocalSkip and settings/rateLocalSkipVPN. A new installation starts with the option ON (decided at the
	first start, together with the enterprise baseline); an existing installation keeps today's behaviour until the owner chooses,
	and is only offered the switch once its own network has actually been refused.
*/

const (
	rateLocalSkipKey = "rateLocalSkip"
	rateLocalVPNKey  = "rateLocalSkipVPN"
	rateLocalPubKey  = "rateLocalSkipPublicIP"
)

type rateLocalView struct {
	Enabled bool   `json:"enabled"`
	VPN     bool   `json:"vpn"`
	Public  bool   `json:"publicip"`
	OwnIP   string `json:"ownip,omitempty"` //the public address that "publicip" stands for
	Decided bool   `json:"decided"`         //the owner (or the first start of a new install) has chosen
	dynamicproxy.LocalRateStats
	Suggest string `json:"suggest,omitempty"` //"enable": the own network was refused and the option is off
	Warning string `json:"warning,omitempty"` //plain words about forwarded headers from a local address
}

// localRateFreshInstall: the first start decided "new installation" (a test seam)
var localRateFreshInstall = func() bool { return baselineMgr != nil && baselineMgr.State().Decision == "fresh" }

// initLocalRateSkip loads the option at start. A new installation (decided "fresh" by the baseline probe) gets it on.
func initLocalRateSkip() {
	if dynamicProxyRouter == nil || sysdb == nil {
		return
	}
	var c dynamicproxy.LocalRateSkip
	if sysdb.KeyExists("settings", rateLocalSkipKey) {
		sysdb.Read("settings", rateLocalSkipKey, &c.Enabled)
		sysdb.Read("settings", rateLocalVPNKey, &c.VPN)
		sysdb.Read("settings", rateLocalPubKey, &c.PublicIP)
	} else if localRateFreshInstall() {
		c.Enabled = true
		sysdb.Write("settings", rateLocalSkipKey, true)
		sysdb.Write("settings", rateLocalVPNKey, false)
	}
	dynamicProxyRouter.SetLocalRateSkip(c)
}

func rateLocalViewNow() rateLocalView {
	c := dynamicProxyRouter.LocalRateSkipConfig()
	v := rateLocalView{Enabled: c.Enabled, VPN: c.VPN, Public: c.PublicIP, OwnIP: currentExternalIP(), Decided: sysdb.KeyExists("settings", rateLocalSkipKey)}
	v.LocalRateStats = dynamicProxyRouter.LocalRateStats()
	if !c.Enabled && v.Refused > 0 {
		v.Suggest = "enable"
	}
	if v.Ambiguous > 0 {
		v.Warning = "Some visitors reach Dunree through a proxy or tunnel on your own network that Dunree is not set up to trust, so their real address is unknown. They are rate limited like anybody else. Add that proxy under Trusted Proxies if you want their real addresses used."
	}
	return v
}

// HandleRateLimitLocal reads or changes the option
func HandleRateLimitLocal(w http.ResponseWriter, r *http.Request) {
	if dynamicProxyRouter == nil {
		utils.SendErrorResponse(w, "the proxy is not running")
		return
	}
	switch r.Method {
	case http.MethodGet:
		js, _ := json.Marshal(rateLocalViewNow())
		utils.SendJSONResponse(w, string(js))
	case http.MethodPost:
		cur := dynamicProxyRouter.LocalRateSkipConfig()
		if enable, err := utils.PostBool(r, "enable"); err == nil {
			cur.Enabled = enable
		} else if !sysdb.KeyExists("settings", rateLocalSkipKey) {
			utils.SendErrorResponse(w, "enable is required (true or false)")
			return
		}
		if vpn, err := utils.PostBool(r, "vpn"); err == nil {
			cur.VPN = vpn
		}
		if pub, err := utils.PostBool(r, "publicip"); err == nil {
			cur.PublicIP = pub
		}
		if err := sysdb.Write("settings", rateLocalSkipKey, cur.Enabled); err != nil {
			utils.SendErrorResponse(w, "could not save the setting")
			return
		}
		sysdb.Write("settings", rateLocalVPNKey, cur.VPN)
		sysdb.Write("settings", rateLocalPubKey, cur.PublicIP)
		dynamicProxyRouter.SetLocalRateSkip(cur)
		utils.SendOK(w)
	default:
		w.Header().Set("Allow", "GET, POST")
		utils.SendErrorResponse(w, "method not allowed")
	}
}
