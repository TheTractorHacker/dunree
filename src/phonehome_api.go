package main

import (
	"encoding/json"
	"net/http"

	"github.com/TheTractorHacker/dunree/mod/netutils"
)

/*
	phonehome_api.go

	GET /api/info/myaddress: the address this request came from, so the phone home can refuse
	"Block" on the address of the person who is looking at the screen ("this is you").
	Everything else the phone home shows comes from endpoints that already exist.

	Session required (authRouter), GET only, readable by read-only accounts, never cached.
	The answer holds only the caller's own address.
*/

func HandleMyAddress(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	out := map[string]string{
		"ip":     requesterIPForGeoDB(r),              //as the proxy resolves a visitor (trusted proxy headers honoured)
		"direct": netutils.GetRequesterIPUntrusted(r), //the address of the connection itself
	}
	js, _ := json.Marshal(out)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(js)
}
