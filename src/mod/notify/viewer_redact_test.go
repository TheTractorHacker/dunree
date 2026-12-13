package notify

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHooksViewForViewerHidesAddresses(t *testing.T) {
	m, err := NewManager("", true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.cfg.Webhooks = []WebhookConfig{{ID: "a", Name: "chat", URL: "https://hooks.slack.com/services/T000/B000/SECRETTOKEN", Secret: "s3cret", Template: `{"t":"x"}`, Enabled: true}}
	m.cfg.Command = CommandConfig{Enabled: true, Path: "/opt/x/notify.sh", Args: []string{"--token=abc"}}

	m.IsViewer = func(r *http.Request) bool { return r.Header.Get("X-Viewer") == "1" }
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/notify/hooks", nil)
	req.Header.Set("X-Viewer", "1")
	m.HandleHooks(rec, req)
	body := rec.Body.String()
	for _, leak := range []string{"SECRETTOKEN", "s3cret", "notify.sh", "--token=abc", `{\"t\"`} {
		if strings.Contains(body, leak) {
			t.Fatalf("viewer response leaks %q: %s", leak, body)
		}
	}
	if !strings.Contains(body, "hooks.slack.com") {
		t.Fatalf("viewer should still see the host: %s", body)
	}

	//an administrator still gets the real address
	rec = httptest.NewRecorder()
	m.HandleHooks(rec, httptest.NewRequest(http.MethodGet, "/api/notify/hooks", nil))
	if !strings.Contains(rec.Body.String(), "SECRETTOKEN") {
		t.Fatalf("administrator view lost the address: %s", rec.Body.String())
	}
}
