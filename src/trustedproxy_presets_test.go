package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/access"
)

func TestTrustedProxyGroupMarking(t *testing.T) {
	builtIn := access.DefaultTrustedProxyList()
	if len(builtIn) == 0 {
		t.Fatal("no built-in list")
	}
	rows := markTrustedProxyGroups([]access.TrustedProxy{{IP: builtIn[0].IP}, {IP: "192.0.2.1", Desc: "edge"}}, builtIn)
	if rows[0].Group != "cloudflare" || rows[1].Group != "" {
		t.Fatalf("group marking wrong: %+v", rows)
	}
	js, _ := json.Marshal(rows)
	if !strings.Contains(string(js), `"IP":"192.0.2.1"`) || strings.Contains(string(js), `"Group":"cloudflare","Group"`) {
		t.Fatalf("unexpected JSON %s", js)
	}
}

func TestTrustedProxyPresetsShape(t *testing.T) {
	rec := httptest.NewRecorder()
	handleTrustedProxyPresets(rec, httptest.NewRequest("GET", "/api/trustedproxy/presets", nil))
	var ps []struct {
		ID     string
		Label  string
		Ranges []struct{ IP, Desc string }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &ps); err != nil {
		t.Fatal(err)
	}
	if len(ps) < 2 || ps[0].ID != "cloudflare" || len(ps[0].Ranges) == 0 {
		t.Fatalf("unexpected presets: %+v", ps)
	}
	for _, p := range ps {
		for _, r := range p.Ranges {
			if err := validateTrustedProxyEntry(r.IP); err != nil {
				t.Errorf("preset %s has an invalid range %q: %v", p.ID, r.IP, err)
			}
		}
	}
}
