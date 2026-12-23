package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/microcosm-cc/bluemonday"

	"github.com/TheTractorHacker/dunree/mod/access"
	"github.com/TheTractorHacker/dunree/mod/eventsystem"
	"github.com/TheTractorHacker/dunree/mod/plugins/dunree_plugin/events"
	"github.com/TheTractorHacker/dunree/mod/utils"
)

/*
	accesslist.go

	This script file is added to extend the
	reverse proxy function to include
	banning / whitelist a specific IP address or country code
*/

/*
	General Function
*/

func handleListAccessRules(w http.ResponseWriter, r *http.Request) {
	allAccessRules := accessController.ListAllAccessRules()
	js, _ := json.Marshal(allAccessRules)
	utils.SendJSONResponse(w, string(js))
}

func handleAttachRuleToHost(w http.ResponseWriter, r *http.Request) {
	ruleid, err := utils.PostPara(r, "id")
	if err != nil {
		utils.SendErrorResponse(w, "invalid rule name")
		return
	}

	host, err := utils.PostPara(r, "host")
	if err != nil {
		utils.SendErrorResponse(w, "invalid rule name")
		return
	}

	//Check if access rule and proxy rule exists
	defer lockRuleEdits()()
	targetProxyEndpoint, err := dynamicProxyRouter.LoadProxy(host)
	if err != nil {
		utils.SendErrorResponse(w, "invalid host given")
		return
	}
	targetProxyEndpoint = targetProxyEndpoint.EditCopy() //change a copy, requests keep reading the published rule
	if !accessController.AccessRuleExists(ruleid) {
		utils.SendErrorResponse(w, "access rule not exists")
		return
	}

	//Update the proxy host acess rule id
	targetProxyEndpoint.AccessFilterUUID = ruleid
	targetProxyEndpoint.UpdateToRuntime()
	err = SaveReverseProxyConfig(targetProxyEndpoint)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	utils.SendOK(w)
}

// Create a new access rule, require name and desc only
func handleCreateAccessRule(w http.ResponseWriter, r *http.Request) {
	ruleName, err := utils.PostPara(r, "name")
	if err != nil {
		utils.SendErrorResponse(w, "invalid rule name")
		return
	}
	ruleDesc, _ := utils.PostPara(r, "desc")
	trustProxy, err := utils.PostBool(r, "trustProxy")
	if err != nil {
		trustProxy = false
	}

	//Filter out injection if any
	p := bluemonday.StripTagsPolicy()
	ruleName = p.Sanitize(ruleName)
	ruleDesc = p.Sanitize(ruleDesc)

	ruleUUID := uuid.New().String()
	newAccessRule := access.AccessRule{
		ID:                    ruleUUID,
		Name:                  ruleName,
		Desc:                  ruleDesc,
		BlacklistEnabled:      false,
		WhitelistEnabled:      false,
		TrustProxyHeadersOnly: trustProxy,
	}

	//Add it to runtime
	err = accessController.AddNewAccessRule(&newAccessRule)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	// emit an event for the new access rule creation
	eventsystem.Publisher.Emit(
		&events.AccessRuleCreatedEvent{
			ID:                    ruleUUID,
			Name:                  ruleName,
			Desc:                  ruleDesc,
			BlacklistEnabled:      false,
			WhitelistEnabled:      false,
			TrustProxyHeadersOnly: trustProxy,
		},
	)

	utils.SendOK(w)
}

// Handle removing an access rule. All proxy endpoint using this rule will be
// set to use the default rule
func handleRemoveAccessRule(w http.ResponseWriter, r *http.Request) {
	ruleID, err := utils.PostPara(r, "id")
	if err != nil {
		utils.SendErrorResponse(w, "invalid rule id given")
		return
	}

	if ruleID == "default" {
		utils.SendErrorResponse(w, "default access rule cannot be removed")
		return
	}

	ruleID = strings.TrimSpace(ruleID)

	//Set all proxy hosts that use this access rule back to using "default"
	allProxyEndpoints := dynamicProxyRouter.GetProxyEndpointsAsMap()
	for _, proxyEndpoint := range allProxyEndpoints {
		if strings.EqualFold(proxyEndpoint.AccessFilterUUID, ruleID) {
			//This proxy endpoint is using the current access filter.
			//set it to default
			proxyEndpoint.AccessFilterUUID = "default"
			proxyEndpoint.UpdateToRuntime()
			err = SaveReverseProxyConfig(proxyEndpoint)
			if err != nil {
				SystemWideLogger.PrintAndLog("Access", "Unable to save updated proxy endpoint "+proxyEndpoint.RootOrMatchingDomain, err)
			} else {
				SystemWideLogger.PrintAndLog("Access", "Updated "+proxyEndpoint.RootOrMatchingDomain+" access filter to \"default\"", nil)
			}
		}
	}

	//Remove the access rule by ID
	err = accessController.RemoveAccessRuleByID(ruleID)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	SystemWideLogger.PrintAndLog("Access", "Access Rule "+ruleID+" removed", nil)
	utils.SendOK(w)
}

// Only the name and desc, for other properties use blacklist / whitelist api
func handleUpadateAccessRule(w http.ResponseWriter, r *http.Request) {
	ruleID, err := utils.PostPara(r, "id")
	if err != nil {
		utils.SendErrorResponse(w, "invalid rule id")
		return
	}
	ruleName, err := utils.PostPara(r, "name")
	if err != nil {
		utils.SendErrorResponse(w, "invalid rule name")
		return
	}
	ruleDesc, _ := utils.PostPara(r, "desc")

	//Filter anything weird
	p := bluemonday.StrictPolicy()
	ruleName = p.Sanitize(ruleName)
	ruleDesc = p.Sanitize(ruleDesc)

	err = accessController.UpdateAccessRule(ruleID, ruleName, ruleDesc)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	utils.SendOK(w)
}

/*
	Blacklist Related
*/

// List a of blacklisted ip address or country code
func handleListBlacklisted(w http.ResponseWriter, r *http.Request) {
	bltype, err := utils.GetPara(r, "type")
	if err != nil {
		bltype = "country"
	}

	ruleID, err := utils.GetPara(r, "id")
	if err != nil {
		//Use default if not set
		ruleID = "default"
	}

	//Load the target rule from access controller
	rule, err := accessController.GetAccessRuleByID(ruleID)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	resulst := []string{}
	switch bltype {
	case "country":
		resulst = rule.GetAllBlacklistedCountryCode()
	case "ip":
		resulst = rule.GetAllBlacklistedIp()
	}

	js, _ := json.Marshal(resulst)
	utils.SendJSONResponse(w, string(js))

}

func handleCountryBlacklistAdd(w http.ResponseWriter, r *http.Request) {
	countryCode, err := utils.PostPara(r, "cc")
	if err != nil {
		utils.SendErrorResponse(w, "invalid or empty country code")
		return
	}

	ruleID, err := utils.PostPara(r, "id")
	if err != nil {
		ruleID = "default"
	}

	comment, _ := utils.PostPara(r, "comment")
	p := bluemonday.StripTagsPolicy()
	comment = p.Sanitize(comment)

	//Load the target rule from access controller
	rule, err := accessController.GetAccessRuleByID(ruleID)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	//Check if the country code contains comma, if yes, split it
	if strings.Contains(countryCode, ",") {
		codes := strings.Split(countryCode, ",")
		for _, code := range codes {
			code = strings.TrimSpace(code)
			rule.AddCountryCodeToBlackList(code, comment)
		}
	} else {
		countryCode = strings.TrimSpace(countryCode)
		rule.AddCountryCodeToBlackList(countryCode, comment)
	}

	utils.SendOK(w)
}

func handleCountryBlacklistRemove(w http.ResponseWriter, r *http.Request) {
	countryCode, err := utils.PostPara(r, "cc")
	if err != nil {
		utils.SendErrorResponse(w, "invalid or empty country code")
		return
	}

	ruleID, err := utils.PostPara(r, "id")
	if err != nil {
		ruleID = "default"
	}

	//Load the target rule from access controller
	rule, err := accessController.GetAccessRuleByID(ruleID)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	//Check if the country code contains comma, if yes, split it
	if strings.Contains(countryCode, ",") {
		codes := strings.Split(countryCode, ",")
		for _, code := range codes {
			code = strings.TrimSpace(code)
			rule.RemoveCountryCodeFromBlackList(code)
		}
	} else {
		countryCode = strings.TrimSpace(countryCode)
		rule.RemoveCountryCodeFromBlackList(countryCode)
	}

	utils.SendOK(w)
}

func handleIpBlacklistAdd(w http.ResponseWriter, r *http.Request) {
	ipAddr, err := utils.PostPara(r, "ip")
	if err != nil {
		utils.SendErrorResponse(w, "invalid or empty ip address")
		return
	}

	ruleID, err := utils.PostPara(r, "id")
	if err != nil {
		ruleID = "default"
	}

	//Load the target rule from access controller
	rule, err := accessController.GetAccessRuleByID(ruleID)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	comment, _ := utils.GetPara(r, "comment")
	p := bluemonday.StripTagsPolicy()
	comment = p.Sanitize(comment)

	rule.AddIPToBlackList(ipAddr, comment)
	utils.SendOK(w)
}

func handleIpBlacklistRemove(w http.ResponseWriter, r *http.Request) {
	ipAddr, err := utils.PostPara(r, "ip")
	if err != nil {
		utils.SendErrorResponse(w, "invalid or empty ip address")
		return
	}

	ruleID, err := utils.PostPara(r, "id")
	if err != nil {
		ruleID = "default"
	}

	//Load the target rule from access controller
	rule, err := accessController.GetAccessRuleByID(ruleID)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	rule.RemoveIPFromBlackList(ipAddr)

	utils.SendOK(w)
}

func handleBlacklistEnable(w http.ResponseWriter, r *http.Request) {
	enable, _ := utils.PostPara(r, "enable")
	ruleID, err := utils.ReadPara(r, "id") //selects the rule, also for the GET that reads the state
	if err != nil {
		ruleID = "default"
	}

	rule, err := accessController.GetAccessRuleByID(ruleID)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	if enable == "" {
		//enable paramter not set
		currentEnabled := rule.BlacklistEnabled
		js, _ := json.Marshal(currentEnabled)
		utils.SendJSONResponse(w, string(js))
	} else {
		enableBlacklist, err := utils.PostBool(r, "enable")
		if err != nil {
			utils.SendErrorResponse(w, "invalid enable state: only true and false is accepted")
			return
		}
		rule.ToggleBlacklist(enableBlacklist)

		eventsystem.Publisher.Emit(&events.BlacklistToggledEvent{
			RuleID:  ruleID,
			Enabled: rule.BlacklistEnabled,
		})

		utils.SendOK(w)
	}
}

/*
	Whitelist Related
*/

func handleListWhitelisted(w http.ResponseWriter, r *http.Request) {
	bltype, err := utils.GetPara(r, "type")
	if err != nil {
		bltype = "country"
	}

	ruleID, err := utils.GetPara(r, "id")
	if err != nil {
		ruleID = "default"
	}

	rule, err := accessController.GetAccessRuleByID(ruleID)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	resulst := []*access.WhitelistEntry{}
	if bltype == "country" {
		resulst = rule.GetAllWhitelistedCountryCode()
	} else if bltype == "ip" {
		resulst = rule.GetAllWhitelistedIp()
	}

	js, _ := json.Marshal(resulst)
	utils.SendJSONResponse(w, string(js))

}

func handleCountryWhitelistAdd(w http.ResponseWriter, r *http.Request) {
	countryCode, err := utils.PostPara(r, "cc")
	if err != nil {
		utils.SendErrorResponse(w, "invalid or empty country code")
		return
	}

	ruleID, err := utils.PostPara(r, "id")
	if err != nil {
		ruleID = "default"
	}

	rule, err := accessController.GetAccessRuleByID(ruleID)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	comment, _ := utils.PostPara(r, "comment")
	p := bluemonday.StrictPolicy()
	comment = p.Sanitize(comment)

	//Check if the country code contains comma, if yes, split it
	if strings.Contains(countryCode, ",") {
		codes := strings.Split(countryCode, ",")
		for _, code := range codes {
			code = strings.TrimSpace(code)
			rule.AddCountryCodeToWhitelist(code, comment)
		}
	} else {
		countryCode = strings.TrimSpace(countryCode)
		rule.AddCountryCodeToWhitelist(countryCode, comment)
	}

	utils.SendOK(w)
}

func handleCountryWhitelistRemove(w http.ResponseWriter, r *http.Request) {
	countryCode, err := utils.PostPara(r, "cc")
	if err != nil {
		utils.SendErrorResponse(w, "invalid or empty country code")
		return
	}

	ruleID, err := utils.PostPara(r, "id")
	if err != nil {
		ruleID = "default"
	}

	rule, err := accessController.GetAccessRuleByID(ruleID)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	//Check if the country code contains comma, if yes, split it
	if strings.Contains(countryCode, ",") {
		codes := strings.Split(countryCode, ",")
		for _, code := range codes {
			code = strings.TrimSpace(code)
			rule.RemoveCountryCodeFromWhitelist(code)
		}
	} else {
		countryCode = strings.TrimSpace(countryCode)
		rule.RemoveCountryCodeFromWhitelist(countryCode)
	}

	utils.SendOK(w)
}

func handleIpWhitelistAdd(w http.ResponseWriter, r *http.Request) {
	ipAddr, err := utils.PostPara(r, "ip")
	if err != nil {
		utils.SendErrorResponse(w, "invalid or empty ip address")
		return
	}

	ruleID, err := utils.PostPara(r, "id")
	if err != nil {
		ruleID = "default"
	}

	rule, err := accessController.GetAccessRuleByID(ruleID)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	comment, _ := utils.PostPara(r, "comment")
	p := bluemonday.StrictPolicy()
	comment = p.Sanitize(comment)

	rule.AddIPToWhiteList(ipAddr, comment)
	utils.SendOK(w)
}

func handleIpWhitelistRemove(w http.ResponseWriter, r *http.Request) {
	ipAddr, err := utils.PostPara(r, "ip")
	if err != nil {
		utils.SendErrorResponse(w, "invalid or empty ip address")
		return
	}

	ruleID, err := utils.PostPara(r, "id")
	if err != nil {
		ruleID = "default"
	}

	rule, err := accessController.GetAccessRuleByID(ruleID)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	rule.RemoveIPFromWhiteList(ipAddr)

	utils.SendOK(w)
}

func handleWhitelistEnable(w http.ResponseWriter, r *http.Request) {
	enable, _ := utils.PostPara(r, "enable")
	ruleID, err := utils.ReadPara(r, "id") //selects the rule, also for the GET that reads the state
	if err != nil {
		ruleID = "default"
	}

	rule, err := accessController.GetAccessRuleByID(ruleID)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	if enable == "" {
		//Return the current enabled state
		currentEnabled := rule.WhitelistEnabled
		js, _ := json.Marshal(currentEnabled)
		utils.SendJSONResponse(w, string(js))
	} else {
		enableWhitelist, err := utils.PostBool(r, "enable")
		if err != nil {
			utils.SendErrorResponse(w, "invalid enable state: only true and false is accepted")
			return
		}
		rule.ToggleWhitelist(enableWhitelist)

		utils.SendOK(w)
	}
}

func handleWhitelistAllowLoopback(w http.ResponseWriter, r *http.Request) {
	enable, _ := utils.PostPara(r, "enable")
	ruleID, err := utils.ReadPara(r, "id") //selects the rule, also for the GET that reads the state
	if err != nil {
		ruleID = "default"
	}

	rule, err := accessController.GetAccessRuleByID(ruleID)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	if enable == "" {
		//Return the current enabled state
		currentEnabled := rule.WhitelistAllowLocalAndLoopback
		js, _ := json.Marshal(currentEnabled)
		utils.SendJSONResponse(w, string(js))
	} else {
		allowLoopback, err := utils.PostBool(r, "enable")
		if err != nil {
			utils.SendErrorResponse(w, "invalid enable state: only true and false is accepted")
			return
		}
		rule.ToggleAllowLoopback(allowLoopback)

		utils.SendOK(w)
	}
}

// Handle toggle for TrustProxyHeadersOnly setting
func handleWhitelistTrustProxy(w http.ResponseWriter, r *http.Request) {
	enable, _ := utils.PostPara(r, "enable")
	ruleID, err := utils.ReadPara(r, "id") //selects the rule, also for the GET that reads the state
	if err != nil {
		ruleID = "default"
	}

	rule, err := accessController.GetAccessRuleByID(ruleID)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	if enable == "" {
		//Return the current enabled state
		currentEnabled := rule.TrustProxyHeadersOnly
		js, _ := json.Marshal(currentEnabled)
		utils.SendJSONResponse(w, string(js))
	} else {
		trustProxy, err := utils.PostBool(r, "enable")
		if err != nil {
			utils.SendErrorResponse(w, "invalid enable state: only true and false is accepted")
			return
		}
		rule.ToggleTrustProxy(trustProxy)

		utils.SendOK(w)
	}
}

/*
	Trusted Proxy Management
*/

// List all trusted proxies
// trustedProxyView is one row of the list: the stored entry plus the managed group it belongs to, if any.
// Group is computed on every call and never stored.
type trustedProxyView struct {
	access.TrustedProxy
	Group string `json:"Group,omitempty"`
}

// markTrustedProxyGroups adds the managed group to the rows that are part of the built-in list
// (the published Cloudflare address ranges).
func markTrustedProxyGroups(proxies, builtIn []access.TrustedProxy) []trustedProxyView {
	managed := map[string]bool{}
	for _, d := range builtIn {
		managed[d.IP] = true
	}
	out := make([]trustedProxyView, 0, len(proxies))
	for _, p := range proxies {
		v := trustedProxyView{TrustedProxy: p}
		if managed[p.IP] {
			v.Group = "cloudflare"
		}
		out = append(out, v)
	}
	return out
}

func handleListTrustedProxies(w http.ResponseWriter, r *http.Request) {
	out := markTrustedProxyGroups(accessController.ListTrustedProxies(), access.DefaultTrustedProxyList())
	js, _ := json.Marshal(out)
	utils.SendJSONResponse(w, string(js))
}

// handleTrustedProxyPresets lists the services the page offers to add with one click. Only ranges that are
// stable or published by the service itself are shipped: the Cloudflare list that is built in, and the shared
// address block (RFC 6598) that NetBird and Tailscale hand out to their peers.
func handleTrustedProxyPresets(w http.ResponseWriter, r *http.Request) {
	type preset struct {
		ID     string                `json:"id"`
		Label  string                `json:"label"`
		Note   string                `json:"note"`
		Ranges []access.TrustedProxy `json:"ranges"`
		Fetch  bool                  `json:"fetch,omitempty"`
	}
	cf := access.DefaultTrustedProxyList()
	for i := range cf {
		if cf[i].Desc == "" {
			cf[i].Desc = "Cloudflare"
		}
	}
	out := []preset{
		{"cloudflare", "Cloudflare", "The address ranges Cloudflare publishes.", cf, false},
		{"fastly", "Fastly", "Fetched from the list Fastly publishes when you add it.", nil, true},
		{"cloudfront", "CloudFront", "Fetched from the list Amazon publishes when you add it.", nil, true},
		{"netbird", "NetBird", "Peers of a mesh VPN get addresses from the shared block 100.64.0.0/10.",
			[]access.TrustedProxy{{IP: "100.64.0.0/10", Desc: "NetBird / Tailscale peers"}}, false},
		{"tailscale", "Tailscale", "Peers of a mesh VPN get addresses from the shared block 100.64.0.0/10.",
			[]access.TrustedProxy{{IP: "100.64.0.0/10", Desc: "NetBird / Tailscale peers"}}, false},
	}
	js, _ := json.Marshal(out)
	utils.SendJSONResponse(w, string(js))
}

// handleTrustedProxyPresetRanges fetches the address ranges a CDN publishes itself (Fastly, CloudFront), so the
// built-in list never goes stale. Nothing is stored here: the page shows the result and adds it only when the
// owner clicks the service. Only these two fixed addresses are ever fetched.
func handleTrustedProxyPresetRanges(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	var url string
	switch id {
	case "fastly":
		url = "https://api.fastly.com/public-ip-list"
	case "cloudfront":
		url = "https://ip-ranges.amazonaws.com/ip-ranges.json"
	default:
		utils.SendErrorResponse(w, "unknown service")
		return
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		utils.SendErrorResponse(w, "Could not reach the list this service publishes. Check the internet connection and try again.")
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		utils.SendErrorResponse(w, "The service did not answer with its list. Try again later.")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		utils.SendErrorResponse(w, "The list could not be read.")
		return
	}
	cidrs := parsePublishedRanges(id, raw)
	if len(cidrs) == 0 {
		utils.SendErrorResponse(w, "The list had no usable address ranges.")
		return
	}
	label := map[string]string{"fastly": "Fastly", "cloudfront": "CloudFront"}[id]
	out := make([]access.TrustedProxy, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, access.TrustedProxy{IP: c, Desc: label})
	}
	js, _ := json.Marshal(out)
	utils.SendJSONResponse(w, string(js))
}

// parsePublishedRanges pulls the valid CIDR ranges out of a Fastly or CloudFront list.
func parsePublishedRanges(id string, raw []byte) []string {
	var found []string
	switch id {
	case "fastly":
		var d struct {
			Addresses []string `json:"addresses"`
			IPv6      []string `json:"ipv6_addresses"`
		}
		if json.Unmarshal(raw, &d) != nil {
			return nil
		}
		found = append(d.Addresses, d.IPv6...)
	case "cloudfront":
		var d struct {
			Prefixes []struct {
				IP      string `json:"ip_prefix"`
				Service string `json:"service"`
			} `json:"prefixes"`
			V6 []struct {
				IP      string `json:"ipv6_prefix"`
				Service string `json:"service"`
			} `json:"ipv6_prefixes"`
		}
		if json.Unmarshal(raw, &d) != nil {
			return nil
		}
		for _, p := range d.Prefixes {
			if p.Service == "CLOUDFRONT" {
				found = append(found, p.IP)
			}
		}
		for _, p := range d.V6 {
			if p.Service == "CLOUDFRONT" {
				found = append(found, p.IP)
			}
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, c := range found {
		if validateTrustedProxyEntry(c) == nil && strings.Contains(c, "/") && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// validateTrustedProxyEntry checks that value is a single IP address or a CIDR range.
// A range that matches every address (/0) is refused: it would make every client a
// trusted proxy and let anyone forge their client address.
func validateTrustedProxyEntry(value string) error {
	if strings.Contains(value, "/") {
		_, cidr, err := net.ParseCIDR(value)
		if err != nil {
			return fmt.Errorf("'%s' is not a valid CIDR range (example: 203.0.113.0/24)", value)
		}
		if ones, _ := cidr.Mask.Size(); ones == 0 {
			return fmt.Errorf("'%s' matches every address and would make every visitor a trusted proxy", value)
		}
		return nil
	}
	if net.ParseIP(value) == nil {
		return fmt.Errorf("'%s' is not a valid IP address or CIDR range", value)
	}
	return nil
}

// Add a new trusted proxy
func handleAddTrustedProxy(w http.ResponseWriter, r *http.Request) {
	ip, err := utils.PostPara(r, "ip")
	if err != nil {
		utils.SendErrorResponse(w, "invalid or empty ip address")
		return
	}

	desc, _ := utils.PostPara(r, "desc")

	//Sanitize inputs
	p := bluemonday.StrictPolicy()
	ip = strings.TrimSpace(ip)
	desc = p.Sanitize(desc)

	if err := validateTrustedProxyEntry(ip); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	//Add the proxy
	added := accessController.AddTrustedProxy(ip, desc)
	if !added {
		utils.SendErrorResponse(w, "proxy already exists")
		return
	}

	//Save to file
	err = accessController.SaveTrustedProxies()
	if err != nil {
		utils.SendErrorResponse(w, "failed to save trusted proxies: "+err.Error())
		return
	}

	utils.SendOK(w)
}

// Remove a trusted proxy
func handleRemoveTrustedProxy(w http.ResponseWriter, r *http.Request) {
	ip, err := utils.PostPara(r, "ip")
	if err != nil {
		utils.SendErrorResponse(w, "invalid or empty ip address")
		return
	}

	ip = strings.TrimSpace(ip)

	//Remove the proxy
	removed := accessController.RemoveTrustedProxy(ip)
	if !removed {
		utils.SendErrorResponse(w, "proxy not found")
		return
	}

	//Save to file
	err = accessController.SaveTrustedProxies()
	if err != nil {
		utils.SendErrorResponse(w, "failed to save trusted proxies: "+err.Error())
		return
	}

	utils.SendOK(w)
}

// Update a trusted proxy (change IP or description)
func handleUpdateTrustedProxy(w http.ResponseWriter, r *http.Request) {
	originalIP, err := utils.PostPara(r, "original_ip")
	if err != nil {
		utils.SendErrorResponse(w, "original ip is required")
		return
	}

	newIP, err := utils.PostPara(r, "new_ip")
	if err != nil {
		utils.SendErrorResponse(w, "new ip is required")
		return
	}

	desc, _ := utils.PostPara(r, "desc")

	//Sanitize inputs
	p := bluemonday.StrictPolicy()
	originalIP = strings.TrimSpace(originalIP)
	newIP = strings.TrimSpace(newIP)
	desc = p.Sanitize(desc)

	if err := validateTrustedProxyEntry(newIP); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	//If IP changed, check if new IP already exists as an entry
	if originalIP != newIP {
		if accessController.TrustedProxyExists(newIP) {
			utils.SendErrorResponse(w, "new ip already exists as trusted proxy")
			return
		}
	}

	//Remove old entry
	removed := accessController.RemoveTrustedProxy(originalIP)
	if !removed {
		utils.SendErrorResponse(w, "original proxy not found")
		return
	}

	//Add new entry
	accessController.AddTrustedProxy(newIP, desc)

	//Save to file
	err = accessController.SaveTrustedProxies()
	if err != nil {
		utils.SendErrorResponse(w, "failed to save trusted proxies: "+err.Error())
		return
	}

	utils.SendOK(w)
}

// Bulk-replace the entire trusted proxy list from a CSV body.
// Each non-empty line must be:  ip/cidr, description
// Lines starting with # are treated as comments and skipped.
func handleBulkUpdateTrustedProxies(w http.ResponseWriter, r *http.Request) {
	csv, err := utils.PostPara(r, "csv")
	if err != nil {
		utils.SendErrorResponse(w, "csv parameter is required")
		return
	}

	p := bluemonday.StrictPolicy()

	// Parse the incoming CSV into (ip, desc) pairs before mutating state
	type entry struct {
		ip   string
		desc string
	}
	var entries []entry
	for lineNo, rawLine := range strings.Split(csv, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ",", 2)
		ip := strings.TrimSpace(parts[0])
		if ip == "" {
			continue
		}
		if err := validateTrustedProxyEntry(ip); err != nil {
			utils.SendErrorResponse(w, fmt.Sprintf("line %d: %s. Nothing was saved.", lineNo+1, err.Error()))
			return
		}
		desc := ""
		if len(parts) == 2 {
			desc = p.Sanitize(strings.TrimSpace(parts[1]))
		}
		entries = append(entries, entry{ip: ip, desc: desc})
	}

	// Remove every existing entry
	for _, proxy := range accessController.ListTrustedProxies() {
		accessController.RemoveTrustedProxy(proxy.IP)
	}

	// Add the new entries in order
	for _, e := range entries {
		accessController.AddTrustedProxy(e.ip, e.desc)
	}

	// Persist
	if err := accessController.SaveTrustedProxies(); err != nil {
		utils.SendErrorResponse(w, "failed to save trusted proxies: "+err.Error())
		return
	}

	utils.SendOK(w)
}

// Reset the trusted proxy list to the built-in defaults and return the new list.
func handleResetDefaultTrustedProxies(w http.ResponseWriter, r *http.Request) {
	// Remove all current entries
	for _, proxy := range accessController.ListTrustedProxies() {
		accessController.RemoveTrustedProxy(proxy.IP)
	}

	// Load defaults
	for _, proxy := range accessController.GetDefaultTrustedProxies() {
		accessController.AddTrustedProxy(proxy.IP, proxy.Desc)
	}

	// Persist
	if err := accessController.SaveTrustedProxies(); err != nil {
		utils.SendErrorResponse(w, "failed to save trusted proxies: "+err.Error())
		return
	}

	// Return the new list so the UI can refresh without an extra round-trip
	result := accessController.ListTrustedProxies()
	js, _ := json.Marshal(result)
	utils.SendJSONResponse(w, string(js))
}

// List all quick ban ip address
func handleListQuickBan(w http.ResponseWriter, r *http.Request) {
	currentSummary := statisticCollector.GetCurrentDailySummary()
	type quickBanEntry struct {
		IpAddr      string
		Count       int
		CountryCode string
	}
	result := []quickBanEntry{}
	currentSummary.RequestClientIp.Range(func(key, value interface{}) bool {
		ip := key.(string)
		count := value.(int)
		thisEntry := quickBanEntry{
			IpAddr: ip,
			Count:  count,
		}

		//Get the country code
		geoinfo, err := geodbStore.ResolveCountryCodeFromIP(ip)
		if err == nil {
			thisEntry.CountryCode = geoinfo.CountryIsoCode
		}

		result = append(result, thisEntry)
		return true
	})

	//Sort result based on count
	sort.Slice(result, func(i, j int) bool {
		return result[i].Count > result[j].Count
	})

	js, _ := json.Marshal(result)
	utils.SendJSONResponse(w, string(js))
}
