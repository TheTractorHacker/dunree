package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/TheTractorHacker/dunree/mod/crowdsec"
	"github.com/TheTractorHacker/dunree/mod/utils"
)

/*
	crowdsecsetupapi.go

	One-click CrowdSec setup and removal (mod/crowdsec/setup.go, docs/guides/crowdsec.md "Let Dunree set it up").
	Everything is admin only (the /api/crowdsec/ prefix is closed for viewers), POSTs carry the CSRF check of the admin
	router and are recorded by the security audit log (crowdsec.setup.start, .undo, .uninstall). Long steps run in the
	background: start and uninstall return at once, the page polls status.

	GET  /api/crowdsec/setup/detect     what this server has and what the button would do (changes nothing)
	GET  /api/crowdsec/setup/status     progress of the running or last setup / removal
	POST /api/crowdsec/setup/start      mode=log|enforce, confirm=true: install if needed, create a key, connect
	POST /api/crowdsec/setup/undo       switch CrowdSec off in Dunree, remove the key and Dunree's bouncer (package stays)
	POST /api/crowdsec/setup/uninstall  confirmtext (the words "remove crowdsec"), password (of the signed-in account),
	                                    purge=true|false (delete CrowdSec's settings and data too; default false): removes the package

	The key CrowdSec creates never appears in an answer, the log or the status.
*/

var crowdsecSetup *crowdsec.Setup

// uninstallPhrase is what the administrator types to confirm a removal (compared without case and extra spaces)
const uninstallPhrase = "remove crowdsec"

func initCrowdSecSetup() {
	if crowdsecSetup != nil || crowdsecMgr == nil {
		return
	}
	crowdsecSetup = crowdsec.NewSetup(crowdsecMgr, crowdsec.SetupDeps{
		HandoffDir: CONF_FOLDER + "/" + crowdsec.DirName,
		Log:        func(msg string) { SystemWideLogger.PrintAndLog("crowdsec", msg, nil) },
	})
}

// provisionCrowdSec applies the hand-off of the installer script and the container variables on a first start.
// It retries for a while because the CrowdSec container may not be reachable yet when Dunree starts.
func provisionCrowdSec() {
	dir := CONF_FOLDER + "/" + crowdsec.DirName
	var prov *crowdsec.Provision
	var from string
	if p, err := crowdsec.ReadProvisionFile(dir); err != nil {
		SystemWideLogger.PrintAndLog("crowdsec", "CrowdSec hand-off file ignored: "+err.Error(), nil)
	} else if p != nil {
		prov, from = p, "installer script"
	}
	if prov == nil {
		p, err := crowdsec.ProvisionFromEnv(os.Getenv)
		if err != nil {
			SystemWideLogger.PrintAndLog("crowdsec", "CrowdSec settings from the environment ignored: "+err.Error(), nil)
			return
		}
		prov, from = p, "environment"
	}
	if prov == nil {
		return
	}
	go func() {
		for i := 0; i < 24; i++ { // about two minutes
			applied, err := crowdsecMgr.Apply(*prov, false)
			if err == nil {
				if applied {
					SystemWideLogger.PrintAndLog("crowdsec", "CrowdSec connected from the "+from+" (mode "+prov.Mode+")", nil)
				}
				if from == "installer script" {
					crowdsec.RemoveProvisionFile(dir)
				}
				return
			}
			if i == 23 {
				SystemWideLogger.PrintAndLog("crowdsec", "CrowdSec could not be connected from the "+from+": "+err.Error(), nil)
				return
			}
			time.Sleep(5 * time.Second)
		}
	}()
}

func HandleCrowdSecSetupDetect(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	js, _ := json.Marshal(crowdsecSetup.Detect(ctx))
	utils.SendJSONResponse(w, string(js))
}

func HandleCrowdSecSetupStatus(w http.ResponseWriter, r *http.Request) {
	js, _ := json.Marshal(crowdsecSetup.Status())
	utils.SendJSONResponse(w, string(js))
}

func HandleCrowdSecSetupStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if c, _ := utils.PostPara(r, "confirm"); c != "true" {
		utils.SendErrorResponse(w, "confirmation missing")
		return
	}
	mode, _ := utils.PostPara(r, "mode")
	d := crowdsecSetup.Detect(r.Context())
	if !d.CanStart {
		utils.SendErrorResponse(w, d.Blocker)
		return
	}
	if err := crowdsecSetup.Start(mode); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	actor, _ := historyActor(r)
	SystemWideLogger.PrintAndLog("crowdsec", "CrowdSec setup started by "+actor+" (mode "+strings.ToLower(strings.TrimSpace(mode))+")", nil)
	utils.SendOK(w)
}

func HandleCrowdSecSetupUndo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	warning, err := crowdsecSetup.Undo(ctx)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	actor, _ := historyActor(r)
	SystemWideLogger.PrintAndLog("crowdsec", "CrowdSec setup undone by "+actor, nil)
	js, _ := json.Marshal(map[string]interface{}{"ok": true, "warning": warning})
	utils.SendJSONResponse(w, string(js))
}

func normPhrase(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), " ")) }

func HandleCrowdSecSetupUninstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if p, _ := utils.PostPara(r, "confirmtext"); normPhrase(p) != uninstallPhrase {
		utils.SendErrorResponse(w, "type the words \""+uninstallPhrase+"\" to confirm")
		return
	}
	pw, _ := utils.PostPara(r, "password")
	if authAgent == nil {
		utils.SendErrorResponse(w, "removing software needs a signed-in account with a password")
		return
	}
	if err := authAgent.ConfirmPassword(r, pw, "crowdsec.uninstall"); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	purge, _ := utils.PostPara(r, "purge")
	d := crowdsecSetup.Detect(r.Context())
	if !d.CanUninstall {
		utils.SendErrorResponse(w, "this server cannot remove CrowdSec from here (needs Linux, root and a known package manager, and CrowdSec installed)")
		return
	}
	if err := crowdsecSetup.StartUninstall(purge == "true"); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	actor, _ := historyActor(r)
	SystemWideLogger.PrintAndLog("crowdsec", "CrowdSec removal started by "+actor+", delete settings and data: "+boolWord(purge == "true"), nil)
	utils.SendOK(w)
}
