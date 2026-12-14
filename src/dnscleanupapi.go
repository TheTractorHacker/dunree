package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TheTractorHacker/dunree/mod/acme"
	"github.com/TheTractorHacker/dunree/mod/dnscleanup"
	"github.com/TheTractorHacker/dunree/mod/secaudit"
	"github.com/TheTractorHacker/dunree/mod/utils"
)

/*
	dnscleanupapi.go

	DNS cleanup (mod/dnscleanup, docs/guides/dns-cleanup.md): list the records of a DNS provider zone, mark the ones
	that are not needed, and move them to a local trash (restorable) or delete them for good.

	Everything is admin only (the /api/dnscleanup/ prefix is closed for viewers), POSTs carry the CSRF check of the
	admin router and are recorded by the security audit log; every record that is removed or restored also gets its
	own audit entry (dnscleanup.record.trash, .delete, .restore). Provider tokens are never returned.

	GET  /api/dnscleanup/state            supported providers, credential sets, chosen set, retention, trash size
	POST /api/dnscleanup/source           id (own | acme:<profile id>): which credentials to use
	POST /api/dnscleanup/token            token (verified against the provider before it is sealed), clear=true removes it
	POST /api/dnscleanup/retention        days (0 = keep until removed by hand), confirmshorter=true
	GET  /api/dnscleanup/zones            zones of the chosen account
	GET  /api/dnscleanup/records          zone: records with the offline hints
	POST /api/dnscleanup/lookup           zone, ids: resolve the targets of CNAME records now (only on request)
	POST /api/dnscleanup/plan             zone, ids, mode=trash|delete: the dry run, changes nothing
	POST /api/dnscleanup/apply            zone, ids, mode, confirmtext, password, ackinuse=true: do it
	GET  /api/dnscleanup/trash            the archive
	POST /api/dnscleanup/restore          ids (archive ids): create the records again
	POST /api/dnscleanup/trash/remove     ids or all=true, confirmtext ("remove from trash"), password: delete archive entries for good
	GET  /api/dnscleanup/export           format=json|csv
*/

var dnsCleanup *dnscleanup.Service

const trashRemovePhrase = "remove from trash"

// acmeDNSProfiles lets the cleanup reuse the DNS credentials of the ACME client
type acmeDNSProfiles struct{ h *acme.ACMEHandler }

func (a acmeDNSProfiles) DNSProfiles() []dnscleanup.ProfileInfo {
	var out []dnscleanup.ProfileInfo
	for _, p := range a.h.ListDNSProfiles() {
		out = append(out, dnscleanup.ProfileInfo{ID: p.ID, Name: p.Name, Provider: p.Provider})
	}
	return out
}

func (a acmeDNSProfiles) DNSProfileCreds(id string) (string, string, error) {
	p, err := a.h.GetDNSProfile(id)
	if err != nil {
		return "", "", err
	}
	return p.Provider, p.Credentials, nil
}

func dnsCleanupHosts() []string {
	if dynamicProxyRouter == nil {
		return nil
	}
	var out []string
	for _, ep := range dynamicProxyRouter.GetProxyEndpointsAsMap() {
		out = append(out, ep.RootOrMatchingDomain)
		out = append(out, ep.MatchingDomainAlias...)
	}
	sort.Strings(out)
	return out
}

// dnsCleanupLocalIPs are the addresses of this server and the floating address of the cluster
func dnsCleanupLocalIPs() []string {
	var out []string
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
				out = append(out, ipn.IP.String())
			}
		}
	}
	if clusterMgr != nil {
		if s, _, err := clusterMgr.LoadVIPShared(); err == nil && s.VIP != "" {
			out = append(out, s.VIP)
		}
	}
	return out
}

func initDNSCleanup() {
	if dnsCleanup != nil || sysdb == nil || acmeHandler == nil {
		return
	}
	svc, err := dnscleanup.New(dnscleanup.Config{
		DB:       sysdb,
		Vault:    dnscleanup.NewVault(CONF_FOLDER + "/" + dnscleanup.DirName),
		Profiles: acmeDNSProfiles{acmeHandler},
		Hosts:    dnsCleanupHosts,
		LocalIPs: dnsCleanupLocalIPs,
		Audit: func(who dnscleanup.Who, event, target, outcome string, detail map[string]string) {
			if secAudit != nil {
				secAudit.Record(secaudit.Event{Actor: who.Actor, IP: who.IP, Event: event, Target: target, Outcome: outcome, Detail: detail})
			}
		},
	})
	if err != nil {
		SystemWideLogger.PrintAndLog("dnscleanup", "DNS cleanup could not start: "+err.Error(), err)
		return
	}
	dnsCleanup = svc
	svc.PurgeExpired()
	go func() { //the trash is emptied of what is older than the retention, twice a day
		for range time.Tick(12 * time.Hour) {
			svc.PurgeExpired()
		}
	}()
}

func dnsWho(r *http.Request) dnscleanup.Who {
	actor, _ := historyActor(r)
	return dnscleanup.Who{Actor: actor, IP: callerIP(r)}
}

// dnsReady answers the request itself when the feature is not available
func dnsReady(w http.ResponseWriter, method string, r *http.Request) bool {
	if r.Method != method {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if dnsCleanup == nil {
		utils.SendErrorResponse(w, "DNS cleanup is not available")
		return false
	}
	return true
}

func sendDNSJSON(w http.ResponseWriter, v any) {
	js, _ := json.Marshal(v)
	utils.SendJSONResponse(w, string(js))
}

func dnsIDs(r *http.Request, key string) []string {
	raw, _ := utils.PostPara(r, key)
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func dnsLimited(ids []string) bool { return len(ids) > dnscleanup.MaxBatch+10 }

func HandleDNSCleanupState(w http.ResponseWriter, r *http.Request) {
	if !dnsReady(w, http.MethodGet, r) {
		return
	}
	sendDNSJSON(w, dnsCleanup.State())
}

func HandleDNSCleanupSource(w http.ResponseWriter, r *http.Request) {
	if !dnsReady(w, http.MethodPost, r) {
		return
	}
	id, _ := utils.PostPara(r, "id")
	if err := dnsCleanup.SetSource(dnsWho(r), id); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	utils.SendOK(w)
}

func HandleDNSCleanupToken(w http.ResponseWriter, r *http.Request) {
	if !dnsReady(w, http.MethodPost, r) {
		return
	}
	if c, _ := utils.PostPara(r, "clear"); c == "true" {
		if err := dnsCleanup.ClearOwnToken(dnsWho(r)); err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
		utils.SendOK(w)
		return
	}
	tok, _ := utils.PostPara(r, "token")
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	n, err := dnsCleanup.SetOwnToken(ctx, dnsWho(r), tok)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	sendDNSJSON(w, map[string]any{"ok": true, "zones": n})
}

func HandleDNSCleanupRetention(w http.ResponseWriter, r *http.Request) {
	if !dnsReady(w, http.MethodPost, r) {
		return
	}
	d, _ := utils.PostPara(r, "days")
	days, err := strconv.Atoi(strings.TrimSpace(d))
	if err != nil {
		utils.SendErrorResponse(w, "enter a number of days")
		return
	}
	cs, _ := utils.PostPara(r, "confirmshorter")
	n, err := dnsCleanup.SetRetention(dnsWho(r), days, cs == "true")
	if err != nil {
		sendDNSJSON(w, map[string]any{"error": err.Error(), "needConfirm": n > 0, "wouldRemove": n})
		return
	}
	sendDNSJSON(w, map[string]any{"ok": true, "removed": n})
}

func HandleDNSCleanupZones(w http.ResponseWriter, r *http.Request) {
	if !dnsReady(w, http.MethodGet, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	zs, err := dnsCleanup.Zones(ctx)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	sendDNSJSON(w, zs)
}

func HandleDNSCleanupRecords(w http.ResponseWriter, r *http.Request) {
	if !dnsReady(w, http.MethodGet, r) {
		return
	}
	zone, _ := utils.GetPara(r, "zone")
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	v, err := dnsCleanup.Records(ctx, zone)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	sendDNSJSON(w, v)
}

func HandleDNSCleanupLookup(w http.ResponseWriter, r *http.Request) {
	if !dnsReady(w, http.MethodPost, r) {
		return
	}
	zone, _ := utils.PostPara(r, "zone")
	ids := dnsIDs(r, "ids")
	if len(ids) > dnscleanup.MaxLookup {
		utils.SendErrorResponse(w, "check at most 40 records at a time")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	res, err := dnsCleanup.Lookup(ctx, zone, ids)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	sendDNSJSON(w, res)
}

func HandleDNSCleanupPlan(w http.ResponseWriter, r *http.Request) {
	if !dnsReady(w, http.MethodPost, r) {
		return
	}
	zone, _ := utils.PostPara(r, "zone")
	mode, _ := utils.PostPara(r, "mode")
	ids := dnsIDs(r, "ids")
	if dnsLimited(ids) {
		utils.SendErrorResponse(w, "too many records marked")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	pl, err := dnsCleanup.Plan(ctx, zone, mode, ids)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	sendDNSJSON(w, pl)
}

func HandleDNSCleanupApply(w http.ResponseWriter, r *http.Request) {
	if !dnsReady(w, http.MethodPost, r) {
		return
	}
	zone, _ := utils.PostPara(r, "zone")
	mode, _ := utils.PostPara(r, "mode")
	if mode != "trash" && mode != "delete" {
		utils.SendErrorResponse(w, "mode must be trash or delete")
		return
	}
	ids := dnsIDs(r, "ids")
	if dnsLimited(ids) {
		utils.SendErrorResponse(w, "too many records marked")
		return
	}
	confirm, _ := utils.PostPara(r, "confirmtext")
	ack, _ := utils.PostPara(r, "ackinuse")
	pw, _ := utils.PostPara(r, "password")
	if authAgent == nil {
		utils.SendErrorResponse(w, "removing DNS records needs a signed-in account with a password")
		return
	}
	// The phrase is checked by the service, the password here. A wrong phrase must not cost a password try, so it is
	// checked first with a dry run that changes nothing.
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Minute)
	defer cancel()
	pl, err := dnsCleanup.Plan(ctx, zone, mode, ids)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	if strings.Join(strings.Fields(strings.ToLower(confirm)), " ") != pl.Phrase {
		utils.SendErrorResponse(w, "type the words \""+pl.Phrase+"\" to confirm")
		return
	}
	if err := authAgent.ConfirmPassword(r, pw, "dnscleanup."+mode); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	res, err := dnsCleanup.Apply(ctx, dnsWho(r), dnscleanup.ApplyRequest{ZoneID: zone, Mode: mode, IDs: ids, ConfirmText: confirm, AckInUse: ack == "true"})
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	sendDNSJSON(w, res)
}

func HandleDNSCleanupTrash(w http.ResponseWriter, r *http.Request) {
	if !dnsReady(w, http.MethodGet, r) {
		return
	}
	sendDNSJSON(w, map[string]any{"entries": dnsCleanup.Trash(), "retentionDays": dnsCleanup.Settings().RetentionDays})
}

func HandleDNSCleanupRestore(w http.ResponseWriter, r *http.Request) {
	if !dnsReady(w, http.MethodPost, r) {
		return
	}
	ids := dnsIDs(r, "ids")
	if dnsLimited(ids) {
		utils.SendErrorResponse(w, "too many records marked")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()
	res, err := dnsCleanup.Restore(ctx, dnsWho(r), ids)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	sendDNSJSON(w, res)
}

func HandleDNSCleanupTrashRemove(w http.ResponseWriter, r *http.Request) {
	if !dnsReady(w, http.MethodPost, r) {
		return
	}
	if p, _ := utils.PostPara(r, "confirmtext"); strings.Join(strings.Fields(strings.ToLower(p)), " ") != trashRemovePhrase {
		utils.SendErrorResponse(w, "type the words \""+trashRemovePhrase+"\" to confirm")
		return
	}
	pw, _ := utils.PostPara(r, "password")
	if authAgent == nil {
		utils.SendErrorResponse(w, "removing archive entries needs a signed-in account with a password")
		return
	}
	if err := authAgent.ConfirmPassword(r, pw, "dnscleanup.trash.remove"); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	all, _ := utils.PostPara(r, "all")
	n, err := dnsCleanup.RemoveFromTrash(dnsWho(r), dnsIDs(r, "ids"), all == "true")
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	sendDNSJSON(w, map[string]any{"ok": true, "removed": n})
}

func HandleDNSCleanupExport(w http.ResponseWriter, r *http.Request) {
	if !dnsReady(w, http.MethodGet, r) {
		return
	}
	format, _ := utils.GetPara(r, "format")
	b, ct, err := dnsCleanup.Export(format)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	ext := "json"
	if strings.HasPrefix(ct, "text/csv") {
		ext = "csv"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", `attachment; filename="dunree-dns-trash.`+ext+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(b)
}
