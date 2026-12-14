package dnscleanup

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeCF follows the documented Cloudflare API closely enough for the provider and the service
type fakeCF struct {
	mu        sync.Mutex
	t         *testing.T
	srv       *httptest.Server
	zones     []map[string]any
	records   map[string][]map[string]any // zone id -> records
	calls     []string
	headers   []http.Header
	nextID    int
	fail      map[string]int // "DELETE <rid>" -> status to answer
	limit429  int            // answer this many requests with 429 first
	token     string         // required bearer token ("" = any)
	pageLimit int            // per_page cap (0 = as asked)
	rateDel   bool           // answer every DELETE with 429
}

const zid1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1"
const zid2 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa2"

func rid(n int) string { return fmt.Sprintf("bbbbbbbbbbbbbbbbbbbbbbbbbbbb%04d", n) }

func newFakeCF(t *testing.T) *fakeCF {
	f := &fakeCF{t: t, records: map[string][]map[string]any{}, fail: map[string]int{}, nextID: 5000}
	f.zones = []map[string]any{{"id": zid1, "name": "Example.COM", "status": "active"}, {"id": zid2, "name": "other.org", "status": "active"}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCF) add(zone string, rec map[string]any) {
	f.records[zone] = append(f.records[zone], rec)
}

func rec(n int, typ, name, content string) map[string]any {
	return map[string]any{"id": rid(n), "type": typ, "name": name, "content": content, "ttl": 1, "proxied": false, "created_on": "2026-01-01T00:00:00Z", "modified_on": "2026-01-02T00:00:00Z"}
}

func (f *fakeCF) reply(w http.ResponseWriter, status int, ok bool, result any, errs []map[string]any, page, pages int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"success": ok, "errors": errs, "result": result, "result_info": map[string]any{"page": page, "total_pages": pages}})
}

func (f *fakeCF) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	f.headers = append(f.headers, r.Header.Clone())
	if f.limit429 > 0 {
		f.limit429--
		w.Header().Set("Retry-After", "1")
		f.reply(w, 429, false, nil, []map[string]any{{"code": 971, "message": "slow down"}}, 0, 0)
		return
	}
	if f.token != "" && r.Header.Get("Authorization") != "Bearer "+f.token {
		f.reply(w, 403, false, nil, []map[string]any{{"code": 9109, "message": "Invalid access token"}}, 0, 0)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/client/v4")
	per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
	if per <= 0 {
		per = 20
	}
	if f.pageLimit > 0 && per > f.pageLimit {
		per = f.pageLimit
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page <= 0 {
		page = 1
	}
	pageOf := func(all []map[string]any) ([]map[string]any, int) {
		pages := (len(all) + per - 1) / per
		if pages == 0 {
			pages = 1
		}
		lo, hi := (page-1)*per, page*per
		if lo > len(all) {
			lo = len(all)
		}
		if hi > len(all) {
			hi = len(all)
		}
		return all[lo:hi], pages
	}
	switch {
	case path == "/zones" && r.Method == "GET":
		items, pages := pageOf(f.zones)
		f.reply(w, 200, true, items, nil, page, pages)
	case strings.HasPrefix(path, "/zones/") && strings.Contains(path, "/dns_records"):
		parts := strings.Split(strings.TrimPrefix(path, "/zones/"), "/")
		zone := parts[0]
		recs, okz := f.records[zone]
		if !okz && zone != zid1 && zone != zid2 {
			f.reply(w, 404, false, nil, []map[string]any{{"code": 7003, "message": "Could not route to /zones/x, perhaps your object identifier is invalid?"}}, 0, 0)
			return
		}
		switch {
		case len(parts) == 2 && r.Method == "GET":
			items, pages := pageOf(recs)
			f.reply(w, 200, true, items, nil, page, pages)
		case len(parts) == 2 && r.Method == "POST":
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			f.nextID++
			body["id"] = rid(f.nextID)
			if _, has := body["content"]; !has {
				body["content"] = "structured"
			}
			f.records[zone] = append(f.records[zone], body)
			f.reply(w, 200, true, body, nil, 1, 1)
		case len(parts) == 3 && r.Method == "DELETE":
			if f.rateDel {
				w.Header().Set("Retry-After", "0")
				f.reply(w, 429, false, nil, nil, 0, 0)
				return
			}
			if st := f.fail["DELETE "+parts[2]]; st != 0 {
				f.reply(w, st, false, nil, []map[string]any{{"code": 1000, "message": "boom"}}, 0, 0)
				return
			}
			for i, x := range recs {
				if x["id"] == parts[2] {
					f.records[zone] = append(recs[:i:i], recs[i+1:]...)
					f.reply(w, 200, true, map[string]any{"id": parts[2]}, nil, 1, 1)
					return
				}
			}
			f.reply(w, 404, false, nil, []map[string]any{{"code": 81044, "message": "Record does not exist."}}, 0, 0)
		default:
			f.reply(w, 405, false, nil, nil, 0, 0)
		}
	default:
		f.reply(w, 404, false, nil, nil, 0, 0)
	}
}

func (f *fakeCF) base() string { return f.srv.URL + "/client/v4" }

func (f *fakeCF) has(zone, id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, x := range f.records[zone] {
		if x["id"] == id {
			return true
		}
	}
	return false
}

func (f *fakeCF) count(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}
