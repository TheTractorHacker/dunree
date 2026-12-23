package sshprox

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The terminal helper must listen on loopback only and answer only the admin proxy, which holds the
// secret of the session. The helper starts ssh only once a terminal connects, so nothing is dialled
func TestTerminalHelperIsLoopbackOnlyAndNeedsTheSessionSecret(t *testing.T) {
	if UseWinTTY || runtime.GOOS != "linux" || !IsWebSSHSupported() {
		t.Skip("needs the embedded gotty on Linux")
	}
	m := NewSSHProxyManager()
	defer m.Close()
	i, err := m.NewSSHProxy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	port := m.GetNextPort()
	if err := i.CreateNewConnection(port, "nobody", "192.0.2.1", 22); err != nil {
		t.Fatal(err)
	}

	base := "http://127.0.0.1:" + strconv.Itoa(port)
	var resp *http.Response
	for n := 0; n < 100; n++ {
		if resp, err = http.Get(base + "/"); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for _, path := range []string{"/", "/auth_token.js"} {
		resp, err = http.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("GET %s without the session secret = %d, want 401", path, resp.StatusCode)
		}
	}

	//Another loopback address is only free when the helper did not take all addresses
	ln, err := net.Listen("tcp4", "127.0.0.2:"+strconv.Itoa(port))
	if err != nil {
		t.Errorf("the helper listens on more than 127.0.0.1: %v", err)
	} else {
		ln.Close()
	}

	//The admin proxy gets through, whatever cookies and credentials the admin's request carries
	for _, path := range []string{"/", "/auth_token.js"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Cookie", "Zoraxy=admin-session")
		req.SetBasicAuth("someone", "else")
		rec := httptest.NewRecorder()
		m.HandleHttpByInstanceId(i.UUID, rec, req)
		body, _ := io.ReadAll(rec.Result().Body)
		if rec.Code != http.StatusOK {
			t.Errorf("proxied GET %s = %d %s", path, rec.Code, body)
		}
		if req.Header.Get("Cookie") != "" {
			t.Errorf("the admin session cookie reached the helper: %q", req.Header.Get("Cookie"))
		}
	}

	//Closing the manager ends the helper process
	m.Close()
	for n := 0; n < 100; n++ {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second)
		if err != nil {
			return
		}
		c.Close()
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("the helper is still listening after Close")
}

func TestThisMachineIsRecognisedHoweverItIsWritten(t *testing.T) {
	targets := []string{"127.0.0.1", "127.9.9.9", "0.0.0.0", "::", "::1", "::ffff:127.0.0.1", "localhost", "0.1.2.3"}
	for _, ip := range localInterfaceIPs() {
		if !ip.IsLinkLocalUnicast() {
			targets = append(targets, ip.String())
		}
	}
	for _, target := range targets {
		if !IsLoopbackIPOrDomain(target) {
			t.Errorf("%s is this machine", target)
		}
		if _, err := PinRemoteTarget(target, 22); err == nil {
			t.Errorf("%s must be refused as a web terminal target", target)
		}
	}
	got, err := PinRemoteTarget("192.0.2.7", 22)
	if err != nil || got != "192.0.2.7" {
		t.Errorf("a remote address stays allowed: %q %v", got, err)
	}
}

func TestSSHCommandConnectsToTheCheckedAddress(t *testing.T) {
	got := strings.Join(sshCommandArgs("u@box.lan", 2222, "box.lan", "192.0.2.7"), " ")
	want := "ssh -t -p 2222 -o HostName=192.0.2.7 -o HostKeyAlias=[box.lan]:2222 -- u@box.lan"
	if got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestGottyEnvironmentDropsInheritedSettings(t *testing.T) {
	env := gottyEnv([]string{"PATH=/bin", "GOTTY_ADDRESS=0.0.0.0", "GOTTY_PERMIT_ARGUMENTS=true"}, "s")
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "GOTTY_ADDRESS") || strings.Contains(joined, "PERMIT") || !strings.Contains(joined, "GOTTY_CREDENTIAL=dunree:s") {
		t.Errorf("unexpected environment: %s", joined)
	}
}
