package main

import (
	"encoding/json"
	"path/filepath"
	"net/http"
	"strconv"
	"strings"

	"github.com/TheTractorHacker/dunree/mod/destguard"
	"github.com/TheTractorHacker/dunree/mod/sshprox"
	"github.com/TheTractorHacker/dunree/mod/utils"
)

/*
	webssh.go

	This script handle the establish of a new ssh proxy object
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
			utils.SendErrorResponse(w, ipaddr+":"+strconv.Itoa(port)+" is not a valid SSH server")
			return
		}
	}

	//Destination restriction (off by default, see mod/destguard): resolve once, check, and hand the
	//checked address to the ssh process so a DNS answer that changes later is not used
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
		utils.SendErrorResponse(w, ipaddr+":"+strconv.Itoa(port)+" is not a valid SSH server")
		return
	}

	//Create a new proxy instance
	instance, err := webSshManager.NewSSHProxy(filepath.Join(TMP_FOLDER, "gotty"))
	if err != nil {
		utils.SendErrorResponse(w, strings.ReplaceAll(err.Error(), "\\", "/"))
		return
	}

	instance.DialAddr = dialAddr

	//Create an ssh process to the target address
	err = instance.CreateNewConnection(webSshManager.GetNextPort(), username, ipaddr, port)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	//Return the instance uuid
	js, _ := json.Marshal(instance.UUID)
	utils.SendJSONResponse(w, string(js))
}

// Check if the host support ssh, or if the target domain (and port, optional) support ssh
func HandleWebSshSupportCheck(w http.ResponseWriter, r *http.Request) {
	domain, err := utils.PostPara(r, "domain")
	if err != nil {
		//Check if ssh supported on this host
		isSupport := sshprox.IsWebSSHSupported()
		js, _ := json.Marshal(isSupport)
		utils.SendJSONResponse(w, string(js))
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
