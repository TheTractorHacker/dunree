package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/TheTractorHacker/dunree/mod/uptime"
	"github.com/TheTractorHacker/dunree/mod/utils"
)

/*
	uptimesettings.go

	Global "which HTTP status codes count as up" setting of the uptime monitor.
	GET  /api/utm/healthyStatus                 -> {"status":"","default":"any"}
	POST /api/utm/healthyStatus  status=<spec>  (empty = any answer except gateway errors)
	GET  /api/utm/retention                     -> {"days":90,"default":90,"min":1,"max":3650,"stored":{...}}
	POST /api/utm/retention  days=<n>           how many days of check history are kept (stored in the database)
	GET  /api/utm/history?id=<target>&days=<n>  hourly series of one target (downsampled history)
	POST /api/utm/history/cleanup               delete the stored history of sites that are not monitored any more
	A rule can override it (ProxyEndpoint.UptimeHealthyStatus). See mod/uptime/statusspec.go.
*/

const uptimeSettingsTable = "uptime"

var uptimeRetention atomic.Int64 //days of check history to keep; 0 = not loaded, use the default

// uptimeRetentionDays is the retention in days (default 90)
func uptimeRetentionDays() int {
	if d := int(uptimeRetention.Load()); uptime.ValidRetention(d) {
		return d
	}
	return uptime.DefaultRetentionDays
}

func loadUptimeSettings() {
	if sysdb == nil {
		return
	}
	sysdb.NewTable(uptimeSettingsTable)
	var days int
	if sysdb.KeyExists(uptimeSettingsTable, "retentionDays") && sysdb.Read(uptimeSettingsTable, "retentionDays", &days) == nil && uptime.ValidRetention(days) {
		uptimeRetention.Store(int64(days))
	}
	var spec string
	if sysdb.Read(uptimeSettingsTable, "healthyStatus", &spec) == nil {
		if err := uptime.SetDefaultHealthyStatus(spec); err != nil {
			SystemWideLogger.PrintAndLog("uptime", "Ignoring invalid saved healthy status list", err)
		}
	}
}

func HandleUptimeHealthyStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		spec, _ := utils.PostPara(r, "status")
		spec = strings.TrimSpace(spec)
		if err := uptime.SetDefaultHealthyStatus(spec); err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
		sysdb.NewTable(uptimeSettingsTable)
		if err := sysdb.Write(uptimeSettingsTable, "healthyStatus", uptime.DefaultHealthyStatus()); err != nil {
			utils.SendErrorResponse(w, "unable to save the setting")
			return
		}
		if uptimeMonitor != nil {
			go uptimeMonitor.ExecuteUptimeCheck()
		}
		utils.SendOK(w)
		return
	}
	js, _ := json.Marshal(map[string]string{"status": uptime.DefaultHealthyStatus()})
	utils.SendJSONResponse(w, string(js))
}

// HandleUptimeRetention reads or sets how long the check history is kept
func HandleUptimeRetention(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		raw, _ := utils.PostPara(r, "days")
		days, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || !uptime.ValidRetention(days) {
			utils.SendErrorResponse(w, "Enter a number of days between "+strconv.Itoa(uptime.MinRetentionDays)+" and "+strconv.Itoa(uptime.MaxRetentionDays)+".")
			return
		}
		sysdb.NewTable(uptimeSettingsTable)
		if err := sysdb.Write(uptimeSettingsTable, "retentionDays", days); err != nil {
			utils.SendErrorResponse(w, "unable to save the setting")
			return
		}
		uptimeRetention.Store(int64(days))
		if uptimeMonitor != nil {
			uptimeMonitor.SetRetentionDays(days)
		}
		utils.SendOK(w)
		return
	}
	out := map[string]interface{}{"days": uptimeRetentionDays(), "default": uptime.DefaultRetentionDays, "min": uptime.MinRetentionDays, "max": uptime.MaxRetentionDays}
	if uptimeMonitor != nil {
		out["stored"] = uptimeMonitor.HistoryStats()
	}
	js, _ := json.Marshal(out)
	utils.SendJSONResponse(w, string(js))
}

// HandleUptimeHistory returns the hourly series of one target
func HandleUptimeHistory(w http.ResponseWriter, r *http.Request) {
	id, err := utils.GetPara(r, "id")
	if err != nil || id == "" {
		utils.SendErrorResponse(w, "id not defined")
		return
	}
	days := 0
	if d, err := utils.GetPara(r, "days"); err == nil {
		days, _ = strconv.Atoi(d)
	}
	if uptimeMonitor == nil {
		utils.SendErrorResponse(w, "the uptime monitor is still starting")
		return
	}
	js, _ := json.Marshal(uptimeMonitor.HourlyHistory(id, days))
	utils.SendJSONResponse(w, string(js))
}

// HandleUptimeDaily returns the day rollups (UTC) of every monitored site: GET /api/utm/daily?days=30
func HandleUptimeDaily(w http.ResponseWriter, r *http.Request) {
	days := 30
	if d, err := utils.GetPara(r, "days"); err == nil && d != "" {
		n, err := strconv.Atoi(d)
		if err != nil || n < 1 || n > 90 {
			utils.SendErrorResponse(w, "invalid days")
			return
		}
		days = n
	}
	if uptimeMonitor == nil {
		utils.SendErrorResponse(w, "the uptime monitor is still starting")
		return
	}
	js, _ := json.Marshal(uptimeMonitor.DailyHistory(days))
	utils.SendJSONResponse(w, string(js))
}

// HandleUptimeHistoryCleanup deletes the stored history of sites that are not monitored any more
func HandleUptimeHistoryCleanup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "405 - Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if uptimeMonitor == nil {
		utils.SendErrorResponse(w, "the uptime monitor is still starting")
		return
	}
	n, err := uptimeMonitor.CleanupOrphanedHistory()
	if err != nil {
		utils.SendErrorResponse(w, "could not remove all of it: "+err.Error())
		return
	}
	js, _ := json.Marshal(map[string]int{"removed": n})
	utils.SendJSONResponse(w, string(js))
}
