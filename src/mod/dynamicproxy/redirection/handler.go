package redirection

import (
	"errors"
	"net/http"
	"strings"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy/rewrite"
)

/*
	handler.go

	This script store the handlers use for handling
	redirection request
*/

// detectDeviceType determines if the request is from a mobile or desktop device
// based on the User-Agent header
func detectDeviceType(r *http.Request) string {
	userAgent := strings.ToLower(r.Header.Get("User-Agent"))

	// List of common mobile device indicators
	mobileIndicators := []string{
		"mobile", "android", "iphone", "ipad", "ipod", "blackberry",
		"windows phone", "webos", "opera mini", "opera mobi",
	}

	for _, indicator := range mobileIndicators {
		if strings.Contains(userAgent, indicator) {
			return "mobile"
		}
	}

	return "desktop"
}

// Check if a request URL is a redirectable URI and device type matches
func (t *RuleTable) IsRedirectable(r *http.Request) bool {
	requestPath := r.Host + r.URL.Path
	rr := t.MatchRedirectRule(requestPath)

	if rr == nil || !rr.Enabled {
		return false
	}

	// Check if device type matches
	if rr.DeviceType == "" || rr.DeviceType == "all" {
		return true
	}

	deviceType := detectDeviceType(r)
	return rr.DeviceType == deviceType
}

// Handle the redirect request, return after calling this function to prevent
// multiple write to the response writer
// Return the status code of the redirection handling
func (t *RuleTable) HandleRedirect(w http.ResponseWriter, r *http.Request) int {
	requestPath := r.Host + r.URL.Path
	rr := t.MatchRedirectRule(requestPath)
	if rr != nil {
		redirectTarget := buildTarget(rr, r.URL.Path, r.URL.RawQuery)

		redirectTarget = rewrite.ExpandTemplateVars(r, redirectTarget) //{{host}} {{client_ip}} {{request_id}} {{external_ip}}

		if t.hits != nil {
			t.hits.record(rr.RedirectURL)
		}
		http.Redirect(w, r, redirectTarget, rr.StatusCode)
		return rr.StatusCode
	} else {
		//Invalid usage
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("500 - Internal Server Error"))
		t.log("Target request URL do not have matching redirect rule. Check with IsRedirectable before calling HandleRedirect!", errors.New("invalid usage"))
		return 500
	}
}

// buildTarget is where a matched rule sends a request for path (and raw query), before the template variables are expanded
func buildTarget(rr *RedirectRule, path string, rawQuery string) string {
	redirectTarget := rr.TargetURL
	if rr.ForwardChildpath {
		//Remove the first / in the path if the redirect target already have tailing slash
		if strings.HasSuffix(redirectTarget, "/") {
			redirectTarget += strings.TrimPrefix(path, "/")
		} else {
			redirectTarget += path
		}

		if rawQuery != "" {
			redirectTarget += "?" + rawQuery
		}
	}

	if !strings.HasPrefix(redirectTarget, "http://") && !strings.HasPrefix(redirectTarget, "https://") {
		redirectTarget = "http://" + redirectTarget
	}
	return redirectTarget
}

// TryResult is the answer of Try: what a visitor asking for an address would get
type TryResult struct {
	Matched    bool   `json:"matched"`
	Rule       string `json:"rule,omitempty"`       //the redirection address that matched
	Target     string `json:"target,omitempty"`     //where the visitor is sent ({{host}}-style variables are not expanded)
	StatusCode int    `json:"statusCode,omitempty"` //301, 307 ...
	Device     string `json:"device,omitempty"`     //"all", "desktop" or "mobile": which visitors the rule is for
	Note       string `json:"note,omitempty"`       //what to know about the result, in plain words
}

// Try says what would happen to a request for "host/path?query" without sending anything: the same matching and the same target
// as HandleRedirect, so the owner can test a rule before a visitor meets it. A rule that is limited to one device type still matches
// here and says so in Note.
func (t *RuleTable) Try(requested string) TryResult {
	requested = strings.TrimSpace(requested)
	requested = strings.TrimPrefix(strings.TrimPrefix(requested, "https://"), "http://")
	query := ""
	if i := strings.Index(requested, "?"); i >= 0 {
		requested, query = requested[:i], requested[i+1:]
	}
	if requested == "" {
		return TryResult{Note: "Type an address such as old.lan/shop/item"}
	}
	path := "/"
	if i := strings.Index(requested, "/"); i >= 0 {
		path = requested[i:]
	}
	rr := t.MatchRedirectRule(requested)
	if rr == nil {
		return TryResult{Note: "No redirection matches this address. It goes to the host that answers for it."}
	}
	res := TryResult{Matched: true, Rule: rr.RedirectURL, Target: buildTarget(rr, path, query), StatusCode: rr.StatusCode, Device: rr.DeviceType}
	if res.Device == "" {
		res.Device = "all"
	}
	if res.Device != "all" {
		res.Note = "This rule is only for " + res.Device + " visitors."
	}
	return res
}
