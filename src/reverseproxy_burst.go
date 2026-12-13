package main

import (
	"encoding/json"
	"errors"
	"github.com/TheTractorHacker/dunree/mod/dynamicproxy"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/TheTractorHacker/dunree/mod/utils"
)

// rateLimitBurstFromRequest reads the optional "rateburst" form parameter (max
// burst size in requests, 0 = same as the rate). When the parameter is absent
// or empty the current value is returned unchanged, so old clients and
// existing configs keep their behaviour.
func rateLimitBurstFromRequest(r *http.Request, current int64) (int64, error) {
	raw, _ := utils.PostPara(r, "rateburst")
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return current, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return 0, errors.New("invalid rate limit burst, must be a number >= 0")
	}
	return n, nil
}

// applyRateExemptForm reads the optional "rateexempt" form parameter of the edit API: a JSON object
// {"Entries":[{"Network","Note","Expires"}],"Paths":[],"SkipStreams":bool}. Absent keeps the stored list. The secret is never
// part of the form (it has its own action in /api/proxy/ratelimit/exempt) and always stays as it is.
func applyRateExemptForm(r *http.Request, ep *dynamicproxy.ProxyEndpoint) error {
	raw, _ := utils.PostPara(r, "rateexempt")
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var in dynamicproxy.RateLimitExempt
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return errors.New("invalid rate limit exemptions")
	}
	if ep.RateLimitExempt != nil {
		in.Secret = ep.RateLimitExempt.Secret
	} else {
		in.Secret = ""
	}
	nx, err := dynamicproxy.NormalizeRateLimitExempt(&in, time.Now())
	if err != nil {
		return err
	}
	ep.RateLimitExempt = nx
	return nil
}
