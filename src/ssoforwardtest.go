package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/TheTractorHacker/dunree/mod/utils"
)

/*
	ssoforwardtest.go

	"Test the login server" of the Forward auth page: one harmless GET to the address typed in the form (nothing is saved),
	redirects are not followed, the answer is cut at 1 KiB and never shown. The destination is checked first: metadata and
	link-local addresses and the unspecified address are refused; loopback and private ranges are allowed because login servers
	normally sit on the own network. POST only, so viewer accounts cannot use it.
*/

type fwdTestResult struct {
	OK      bool   `json:"ok"`
	Status  int    `json:"status,omitempty"`
	Millis  int64  `json:"ms,omitempty"`
	Message string `json:"message"`
}

func forwardAuthDestinationRefused(host string) string {
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return "The name does not resolve to an address."
	}
	for _, ip := range ips {
		if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			return "That address is not allowed here (metadata, link-local and similar addresses are refused)."
		}
	}
	return ""
}

func HandleForwardAuthTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	reply := func(res fwdTestResult) {
		js, _ := json.Marshal(res)
		utils.SendJSONResponse(w, string(js))
	}
	raw, _ := utils.PostPara(r, "address")
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		reply(fwdTestResult{Message: "Enter the address of your login server, starting with http:// or https://."})
		return
	}
	if why := forwardAuthDestinationRefused(u.Hostname()); why != "" {
		reply(fwdTestResult{Message: why})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	req.Header.Set("User-Agent", "Dunree-forward-auth-test")
	client := &http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	start := time.Now()
	resp, err := client.Do(req)
	ms := time.Since(start).Milliseconds()
	if err != nil {
		reply(fwdTestResult{Millis: ms, Message: "The login server did not answer. Check the address, that it is running, and that this machine can reach it."})
		return
	}
	defer resp.Body.Close()
	res := fwdTestResult{OK: true, Status: resp.StatusCode, Millis: ms}
	switch {
	case resp.StatusCode >= 500:
		res.OK = false
		res.Message = "The login server answered with an error. It is reachable but not healthy."
	case resp.StatusCode == 404:
		res.Message = "The server answered, but this exact address was not found. Many login servers only answer on a path such as /api/authz/forward-auth: use the preset for your server."
	default:
		res.Message = "The login server answers. Visitors without a login will be sent to it."
	}
	reply(res)
}
