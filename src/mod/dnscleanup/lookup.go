package dnscleanup

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"
)

// MaxLookup is the most records one "check now" may resolve
const MaxLookup = 40

// LookupResult is the answer for one record
type LookupResult struct {
	ID     string `json:"id"`
	Status string `json:"status"` // ok, missing, unknown, skipped
	Target string `json:"target,omitempty"`
}

// Lookup resolves the target of CNAME records through this server's resolver, only when the administrator asks
// (the page's "Check now" button). Records of other types are skipped: their content is an address or text.
func (s *Service) Lookup(ctx context.Context, zoneID string, ids []string) ([]LookupResult, error) {
	if len(ids) == 0 || len(ids) > MaxLookup {
		return nil, errors.New("check between 1 and 40 records at a time")
	}
	v, err := s.Records(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	byID := map[string]Record{}
	for _, r := range v.Records {
		byID[r.ID] = r
	}
	resolve := s.resolve
	if resolve == nil {
		resolve = func(ctx context.Context, host string) error {
			_, err := net.DefaultResolver.LookupHost(ctx, host)
			return err
		}
	}
	var out []LookupResult
	for _, id := range ids {
		r, ok := byID[id]
		if !ok {
			out = append(out, LookupResult{ID: id, Status: "unknown"})
			continue
		}
		tgt := canon(r.Content)
		if r.Type != "CNAME" || tgt == "" || strings.ContainsAny(tgt, " /") {
			out = append(out, LookupResult{ID: id, Status: "skipped"})
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		err := resolve(cctx, tgt)
		cancel()
		res := LookupResult{ID: id, Target: tgt, Status: "ok"}
		var de *net.DNSError
		switch {
		case err == nil:
		case errors.As(err, &de) && de.IsNotFound:
			res.Status = "missing"
		default:
			res.Status = "unknown" // timeout or resolver trouble: not proof of anything
		}
		out = append(out, res)
	}
	return out, nil
}
