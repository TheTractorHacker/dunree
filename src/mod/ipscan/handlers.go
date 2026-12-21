package ipscan

/*
	ipscan http handlers

	This script provide http handlers for ipscan module
*/

import (
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/TheTractorHacker/dunree/mod/utils"
)

// HandleScanPort is the HTTP handler for scanning opened ports on a given IP address
func HandleScanPort(w http.ResponseWriter, r *http.Request) {
	targetIp, err := utils.GetPara(r, "ip")
	if err != nil {
		utils.SendErrorResponse(w, "target IP address not given")
		return
	}

	// Check if the IP is a valid IP address
	ip := net.ParseIP(targetIp)
	if ip == nil {
		utils.SendErrorResponse(w, "invalid IP address")
		return
	}

	if err := CheckTarget(targetIp); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	// Scan the ports
	openPorts := ScanPorts(targetIp)
	jsonData, err := json.Marshal(openPorts)
	if err != nil {
		utils.SendErrorResponse(w, "failed to marshal JSON")
		return
	}

	utils.SendJSONResponse(w, string(jsonData))
}

// HandleIpScan is the HTTP handler for scanning IP addresses in a given range or CIDR
func HandleIpScan(w http.ResponseWriter, r *http.Request) {
	cidr, err := utils.PostPara(r, "cidr")
	if err != nil {
		//Ip range mode
		start, err := utils.PostPara(r, "start")
		if err != nil {
			utils.SendErrorResponse(w, "missing start ip")
			return
		}

		end, err := utils.PostPara(r, "end")
		if err != nil {
			utils.SendErrorResponse(w, "missing end ip")
			return
		}

		discoveredHosts, err := ScanIpRange(start, end)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		js, _ := json.Marshal(discoveredHosts)
		utils.SendJSONResponse(w, string(js))
	} else {
		//CIDR mode
		discoveredHosts, err := ScanCIDRRange(cidr)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}

		js, _ := json.Marshal(discoveredHosts)
		utils.SendJSONResponse(w, string(js))
	}
}

// PortCheckResult is the answer of HandlePortCheck.
type PortCheckResult struct {
	Target string `json:"target"`
	Port   int    `json:"port"`
	Open   bool   `json:"open"`
	Ms     int64  `json:"ms"`
	Error  string `json:"error,omitempty"`
}

// HandlePortCheck answers whether one TCP port of one host accepts a connection (host name or address, port 1-65535).
// The same destination restriction as the scanners applies to every address the name resolves to.
func HandlePortCheck(w http.ResponseWriter, r *http.Request) {
	host, err := utils.GetPara(r, "target")
	if err != nil || strings.TrimSpace(host) == "" {
		utils.SendErrorResponse(w, "target not given")
		return
	}
	host = strings.TrimSpace(host)
	portStr, _ := utils.GetPara(r, "port")
	port, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || port < 1 || port > 65535 {
		utils.SendErrorResponse(w, "the port must be a number from 1 to 65535")
		return
	}
	var addrs []string
	if ip := net.ParseIP(host); ip != nil {
		addrs = []string{ip.String()}
	} else {
		ips, lerr := net.LookupIP(host)
		if lerr != nil || len(ips) == 0 {
			utils.SendErrorResponse(w, "the name "+host+" could not be found")
			return
		}
		for _, ip := range ips {
			addrs = append(addrs, ip.String())
		}
	}
	for _, a := range addrs {
		if cerr := CheckTarget(a); cerr != nil {
			utils.SendErrorResponse(w, cerr.Error())
			return
		}
	}
	res := PortCheckResult{Target: host, Port: port}
	start := time.Now()
	conn, derr := net.DialTimeout("tcp", net.JoinHostPort(addrs[0], strconv.Itoa(port)), 3*time.Second)
	res.Ms = time.Since(start).Milliseconds()
	if derr == nil {
		conn.Close()
		res.Open = true
	}
	js, _ := json.Marshal(res)
	utils.SendJSONResponse(w, string(js))
}
