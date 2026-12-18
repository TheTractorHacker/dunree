package main

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TheTractorHacker/dunree/mod/acme"
	"github.com/TheTractorHacker/dunree/mod/dynamicproxy"
	"github.com/TheTractorHacker/dunree/mod/utils"
)

/*
	certoverview.go

	Data for the Certificates page header: which sites have no matching certificate yet, and why the
	last order of a certificate failed (in plain words). Failures are kept in memory only, one entry per
	certificate name, at most certFailMax entries, cleared when the same certificate is issued again.
	Read only (GET), so viewer accounts can see it.
*/

const (
	certFailMax    = 64
	certFailMsgMax = 600
)

type certFailure struct {
	Cert    string   `json:"Cert"`
	Domains []string `json:"Domains"`
	CA      string   `json:"CA,omitempty"`
	When    int64    `json:"When"`             // unix seconds
	Reason  string   `json:"Reason"`           // plain-language explanation, may be empty
	Detail  string   `json:"Detail,omitempty"` // the CA's own message, trimmed
}

var certFailures = struct {
	sync.Mutex
	m map[string]certFailure
}{m: map[string]certFailure{}}

// recordCertEvent keeps the latest failure of each certificate and forgets it once the certificate is issued.
func recordCertEvent(ev acme.CertEvent) {
	certFailures.Lock()
	defer certFailures.Unlock()
	switch ev.Type {
	case acme.EventCertIssued:
		delete(certFailures.m, ev.CertName)
	case acme.EventCertFailed:
		f := certFailure{Cert: ev.CertName, Domains: ev.Domains, CA: ev.CA, When: time.Now().Unix()}
		f.Reason, f.Detail = splitCertError(ev.Error)
		if _, known := certFailures.m[ev.CertName]; !known && len(certFailures.m) >= certFailMax {
			var oldest string
			var at int64 = 1<<62 - 1
			for k, v := range certFailures.m {
				if v.When < at {
					oldest, at = k, v.When
				}
			}
			delete(certFailures.m, oldest)
		}
		certFailures.m[ev.CertName] = f
	}
}

// splitCertError separates the plain-language hint (added by the ACME module) from the CA message.
func splitCertError(msg string) (reason, detail string) {
	msg = strings.TrimSpace(msg)
	if i := strings.Index(msg, "\n\nHint: "); i >= 0 {
		reason = strings.TrimSpace(msg[i+len("\n\nHint: "):])
		msg = strings.TrimSpace(msg[:i])
	}
	if len(msg) > certFailMsgMax {
		msg = msg[:certFailMsgMax] + "..."
	}
	if len(reason) > certFailMsgMax {
		reason = reason[:certFailMsgMax] + "..."
	}
	return reason, msg
}

// handleCertOverview: GET /api/cert/overview -> {Needing: [host...], Failures: [...]}
func handleCertOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		utils.SendErrorResponse(w, "GET only")
		return
	}
	needing := []string{}
	seen := map[string]bool{}
	check := func(host string) {
		host = strings.TrimSpace(host)
		if host == "" || seen[host] || strings.HasPrefix(host, "*") {
			return
		}
		seen[host] = true
		pub, _, err := tlsCertManager.GetCertificateByHostname(host)
		name := strings.TrimSuffix(filepath.Base(pub), filepath.Ext(pub))
		if err != nil || pub == "" || name == "localhost" {
			needing = append(needing, host)
		}
	}
	dynamicProxyRouter.ProxyEndpoints.Range(func(_, value interface{}) bool {
		ept, ok := value.(*dynamicproxy.ProxyEndpoint)
		if !ok || ept == nil || ept.Disabled {
			return true
		}
		check(ept.RootOrMatchingDomain)
		for _, alias := range ept.MatchingDomainAlias {
			check(alias)
		}
		return true
	})
	sort.Strings(needing)
	certFailures.Lock()
	fails := make([]certFailure, 0, len(certFailures.m))
	for _, f := range certFailures.m {
		fails = append(fails, f)
	}
	certFailures.Unlock()
	sort.Slice(fails, func(i, j int) bool { return fails[i].When > fails[j].When })
	js, _ := json.Marshal(map[string]interface{}{"Needing": needing, "Failures": fails})
	utils.SendJSONResponse(w, string(js))
}
