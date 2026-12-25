package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/TheTractorHacker/dunree/mod/auth"
	"github.com/TheTractorHacker/dunree/mod/destguard"
	"github.com/TheTractorHacker/dunree/mod/sshprox"
	"github.com/TheTractorHacker/dunree/mod/utils"
)

/*
	webssh.go

	The web terminal of the admin interface (mod/sshprox). HandleCreateProxySession checks the target
	and returns a one-time secret, HandleWebSshTerminal takes it when the terminal page opens its
	WebSocket. Both are for administrators only (mod/auth/router.go).
*/

func HandleCreateProxySession(w http.ResponseWriter, r *http.Request) {
	//Get what ip address and port to connect to
	ipaddr, err := utils.PostPara(r, "ipaddr")
	if err != nil {
		http.Error(w, "Invalid Usage", http.StatusInternalServerError)
		return
	}

	portString, err := utils.PostPara(r, "port")
	if err != nil {
		portString = "22"
	}

	username, err := utils.PostPara(r, "username")
	if err != nil {
		username = ""
	}

	port, err := strconv.Atoi(portString)
	if err != nil {
		utils.SendErrorResponse(w, "invalid port number given")
		return
	}

	//Unless -sshlb is set, the target must not be this machine. The name is resolved once and the
	//checked address is what gets connected to
	ipaddr = strings.TrimSpace(ipaddr)
	dialAddr := ""
	if !*allowSshLoopback {
		dialAddr, err = sshprox.PinRemoteTarget(ipaddr, port)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
		if dialAddr == "" {
			utils.SendErrorResponse(w, "No SSH server answered at "+ipaddr+":"+strconv.Itoa(port)+". Check the address and the port.")
			return
		}
	}

	//Destination restriction (off by default, see mod/destguard): resolve once, check, and hand the
	//checked address to the terminal so a DNS answer that changes later is not used
	if destguard.Restricting() {
		ips, err := destguard.Default().Resolve(r.Context(), ipaddr, port, true)
		if err != nil {
			utils.SendErrorResponse(w, "destination refused: "+err.Error())
			return
		}
		ipaddr = ips[0].Unmap().String()
		dialAddr = ""
		if !*allowSshLoopback && sshprox.IsLoopbackIPOrDomain(ipaddr) {
			utils.SendErrorResponse(w, sshprox.ErrLocalTarget.Error())
			return
		}
	}

	//Check if the target is a valid ssh endpoint
	checkAddr := dialAddr
	if checkAddr == "" {
		checkAddr = ipaddr
	}
	if !sshprox.IsSSHConnectable(checkAddr, port) {
		utils.SendErrorResponse(w, "No SSH server answered at "+ipaddr+":"+strconv.Itoa(port)+". Check the address and the port.")
		return
	}

	ticket, err := webSshManager.NewTicket(webSshOwner(w, r), sshprox.Target{Username: strings.TrimSpace(username), Host: ipaddr, Port: port, DialAddr: dialAddr})
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	js, _ := json.Marshal(ticket)
	utils.SendJSONResponse(w, string(js))
}

// webSshOwner is the account a terminal belongs to ("" without sign-in, -noauth)
func webSshOwner(w http.ResponseWriter, r *http.Request) string {
	if !requireAuth {
		return ""
	}
	name, _ := authAgent.GetUserName(w, r)
	return name
}

// HandleWebSshTerminal is the WebSocket of a terminal. The terminal ends when the administrator signs out
func HandleWebSshTerminal(w http.ResponseWriter, r *http.Request) {
	signedIn := r.Clone(context.Background()) //own copy: each check reads the session cookie again
	webSshManager.ServeTerminal(w, r, r.URL.Query().Get("id"), sshprox.Access{
		Owner:    webSshOwner(w, r),
		OriginOK: adminOriginPolicy.SameOrigin,
		StillAllowed: func() bool {
			return !requireAuth || authAgent.RequestRole(signedIn.Clone(context.Background())) == auth.RoleAdmin
		},
	})
}

// Check if the host support ssh, or if the target domain (and port, optional) support ssh
func HandleWebSshSupportCheck(w http.ResponseWriter, r *http.Request) {
	domain, err := utils.PostPara(r, "domain")
	if err != nil {
		//The terminal is part of the program, so every platform has it
		utils.SendJSONResponse(w, "true")
	} else {
		//Domain is given. Check if port is given
		portString, err := utils.PostPara(r, "port")
		if err != nil {
			portString = "22"
		}

		port, err := strconv.Atoi(portString)
		if err != nil {
			utils.SendErrorResponse(w, "invalid port number given")
			return
		}

		if port < 1 || port > 65534 {
			utils.SendErrorResponse(w, "invalid port number given")
			return
		}

		looksLikeSSHServer := sshprox.IsSSHConnectable(domain, port)
		js, _ := json.Marshal(looksLikeSSHServer)
		utils.SendJSONResponse(w, string(js))
	}
}
