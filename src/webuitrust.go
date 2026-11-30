package main

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TheTractorHacker/dunree/mod/cluster"
	"github.com/TheTractorHacker/dunree/mod/utils"
	"github.com/TheTractorHacker/dunree/mod/webuitls"
)

/*
	webuitrust.go

	"Make this app installable": a phone or computer only installs Dunree as an app (and only runs its service worker)
	when it trusts the certificate of the admin page. With -webui_tls auto the page is signed by the Dunree local CA
	(mod/webuitls/ca.go); this file tells the page about that CA and hands out its PUBLIC certificate, nothing else.

	  GET /api/webui/trust            what the "Make this app installable" card shows (no secret)
	  GET /api/webui/ca?format=...    the public CA certificate: crt (DER, Android and Mac), cer (DER, Windows),
	                                  pem (Linux, Firefox), mobileconfig (iPhone and iPad)

	Both need a login like the rest of the admin page. The CA key is never read by this file.
*/

var webUICertInfo *webuitls.CertInfo //set at start when -webui_tls is on

func webUIDir() string { return filepath.Join(*path_conf, "webui") }

// floatingIPForCert reads the floating IP from the shared floating IP settings (conf/ha/vip.json), if there is one,
// so the admin certificate also covers it (a browser opens Dunree through that address).
func floatingIPForCert(confDir string) []net.IP {
	b, err := os.ReadFile(filepath.Join(confDir, "ha", "vip.json"))
	if err != nil {
		return nil
	}
	var v struct {
		VIP string `json:"vip"`
	}
	if json.Unmarshal(b, &v) != nil {
		return nil
	}
	s := strings.TrimSpace(v.VIP)
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if ip := net.ParseIP(s); ip != nil {
		return []net.IP{ip}
	}
	return nil
}

type webUITrustInfo struct {
	Mode              string   `json:"mode"`  //off, auto or custom
	HasCA             bool     `json:"hasCA"` //a Dunree local CA signs this page (auto)
	CAName            string   `json:"caName,omitempty"`
	CAFingerprint     string   `json:"caFingerprint,omitempty"`
	CANotAfter        int64    `json:"caNotAfter,omitempty"`
	ServerFingerprint string   `json:"serverFingerprint,omitempty"`
	ServerNotAfter    int64    `json:"serverNotAfter,omitempty"`
	Addresses         []string `json:"addresses,omitempty"` //what the server certificate covers
	FloatingIP        string   `json:"floatingIP,omitempty"`
	Role              string   `json:"role"`     //standalone, primary, follower, ...
	CAShared          bool     `json:"caShared"` //the same CA is on both servers of the cluster
	CAOwn             bool     `json:"caOwn"`    //the cluster is linked but each server keeps its own CA
	Formats           []string `json:"formats,omitempty"`
}

func webUITrust() webUITrustInfo {
	out := webUITrustInfo{Mode: *webUITLSMode, Role: "standalone"}
	if clusterMgr != nil {
		if r := clusterMgr.Role(); r != "" {
			out.Role = r
		}
	}
	ci := webUICertInfo
	if ci == nil {
		return out
	}
	out.ServerFingerprint = ci.Fingerprint
	out.ServerNotAfter = ci.NotAfter.Unix()
	if leaf := ci.Certificate.Leaf; leaf != nil {
		for _, ip := range leaf.IPAddresses {
			out.Addresses = append(out.Addresses, ip.String())
		}
		out.Addresses = append(out.Addresses, leaf.DNSNames...)
	}
	if ips := floatingIPForCert(CONF_FOLDER); len(ips) > 0 {
		out.FloatingIP = ips[0].String()
	}
	if ci.CA == nil {
		return out
	}
	out.HasCA = true
	out.CAName = ci.CA.Cert.Subject.CommonName
	out.CAFingerprint = ci.CA.Fingerprint()
	out.CANotAfter = ci.CA.Cert.NotAfter.Unix()
	out.Formats = []string{"mobileconfig", "crt", "cer", "pem"}
	switch out.Role {
	case cluster.RolePrimary:
		out.CAShared = !clusterMgr.Config().OwnWebUICA
		out.CAOwn = !out.CAShared
	case cluster.RoleFollower:
		for _, it := range clusterMgr.SyncItems() {
			if it.ID == "webuica" && it.State == cluster.ItemSynced {
				out.CAShared = true
			}
		}
		out.CAOwn = !out.CAShared
	}
	return out
}

// HandleWebUITrust answers GET /api/webui/trust.
func HandleWebUITrust(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		utils.SendErrorResponse(w, "GET only")
		return
	}
	js, _ := json.Marshal(webUITrust())
	w.Header().Set("Cache-Control", "no-store")
	utils.SendJSONResponse(w, string(js))
}

// HandleWebUICA answers GET /api/webui/ca?format=crt|cer|pem|mobileconfig with the PUBLIC CA certificate.
func HandleWebUICA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	ci := webUICertInfo
	if ci == nil || ci.CA == nil {
		http.Error(w, "This server does not use a Dunree local CA (Settings > Web UI certificate).", http.StatusNotFound)
		return
	}
	ca := ci.CA
	var body []byte
	var ctype, name string
	switch r.URL.Query().Get("format") {
	case "mobileconfig":
		body, ctype, name = webuitls.MobileConfig(ca.Cert), "application/x-apple-aspen-config", "dunree-local-ca.mobileconfig"
	case "cer":
		body, ctype, name = ca.Cert.Raw, "application/x-x509-ca-cert", "dunree-local-ca.cer"
	case "pem":
		body, ctype, name = ca.PEM, "application/x-pem-file", "dunree-local-ca.pem"
	case "crt", "":
		body, ctype, name = ca.Cert.Raw, "application/x-x509-ca-cert", "dunree-local-ca.crt"
	default:
		http.Error(w, "Unknown format", http.StatusBadRequest)
		return
	}
	h := w.Header()
	h.Set("Content-Type", ctype)
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Last-Modified", ca.Cert.NotBefore.UTC().Format(time.RFC1123))
	w.Write(body)
}
