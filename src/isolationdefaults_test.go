package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy/dpcore"
	"github.com/TheTractorHacker/dunree/mod/wirecompat"
)

// A new installation does not name its software to unknown hosts and backends, an existing one is left alone
func TestNewInstallsKeepTheSoftwareNamePrivate(t *testing.T) {
	for _, fresh := range []bool{false, true} {
		t.Run(map[bool]string{false: "existing", true: "new"}[fresh], func(t *testing.T) {
			wirecompat.SetHideIdentity(false)
			baselineSetup(t, fresh)
			if wirecompat.HideIdentity() != fresh {
				t.Fatalf("hidden = %v", wirecompat.HideIdentity())
			}
			if fresh && (dpcore.ForwardedServer("uuid") != "" || dpcore.IdentityUserAgent("3.3.6") != "") {
				t.Error("backends are still told the name")
			}
			//the choice is stored and survives a restart
			wirecompat.SetHideIdentity(false)
			initWireCompat()
			if wirecompat.HideIdentity() != fresh {
				t.Errorf("after a restart hidden = %v", wirecompat.HideIdentity())
			}
		})
	}
}

func TestSoftwareNameSettingIsChangedByPostOnly(t *testing.T) {
	old := wirecompat.HideIdentity()
	defer wirecompat.SetHideIdentity(old)
	baselineSetup(t, false)
	wirecompat.SetHideIdentity(false)
	r := httptest.NewRequest(http.MethodPost, "/api/compat/identity", strings.NewReader("hide=true"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	HandleHideIdentity(w, r)
	if w.Code != http.StatusOK || !wirecompat.HideIdentity() {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
