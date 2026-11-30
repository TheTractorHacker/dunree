package cluster

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/TheTractorHacker/dunree/mod/cluster/vip"
)

// Admin routes of the automatic link (admin only, registered with the other cluster routes).
const (
	LinkRouteState   = "/api/cluster/autolink/state"
	LinkRouteRestore = "/api/cluster/autolink/restore"
	LinkRouteProbe   = "/api/cluster/autolink/probe"
	LinkRouteLeave   = "/api/cluster/autolink/leave"
)

var probeLimiter = NewRateLimiter(12, time.Minute)

// ---- the script options (the link inside the floating IP scripts) ----

// VIPLinkInfo tells the page what the generated script does about linking.
type VIPLinkInfo struct {
	Mode      string `json:"mode"` //none, primary, follower
	Reason    string `json:"reason,omitempty"`
	ExpiresAt int64  `json:"expiresAt,omitempty"`
	MainURL   string `json:"mainUrl,omitempty"`
}

func (m *Manager) adminPort() string {
	if m.opt.AdminPort == nil {
		return ""
	}
	p := strings.TrimSpace(m.opt.AdminPort())
	if i := strings.LastIndexByte(p, ':'); i >= 0 {
		p = p[i+1:]
	}
	if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
		return ""
	}
	return p
}

// vipLinkOpts builds the script option for "link the servers" and fills info.
// A script is never refused because of the link: when it cannot link it says why.
func (m *Manager) vipLinkOpts(s *vip.Shared, l *vip.Local, env *vip.Env, info *VIPLinkInfo) vip.ScriptOpts {
	*info = VIPLinkInfo{Mode: "none"}
	return vip.ScriptOpts{Link: func(role, source, mainAddr string) *vip.Link {
		selfSrc := ""
		if self, err := vip.Resolve(s, l, env.Interfaces); err == nil {
			selfSrc = self.Source
		}
		cur := m.Role()
		switch role {
		case "Main server":
			if selfSrc != source {
				info.Reason = "The main server links itself when its own script is pasted on it. Open Dunree on " + source + " to copy that one."
				return nil
			}
			if cur != RoleStandalone && cur != RolePrimary {
				info.Reason = "This server already takes part in a cluster or a Fleet, so the script leaves that alone."
				return nil
			}
			info.Mode = "primary"
			return &vip.Link{Mode: "primary", Dirs: m.AutolinkDirs()}
		default:
			if selfSrc == "" || selfSrc != mainAddr {
				info.Reason = "Make the backup script on the Dunree page of the main server (" + mainAddr + "): only it can make the one-time link code."
				return nil
			}
			if cur != RolePrimary {
				info.Reason = "Paste the main server's script on the main server first. It becomes the main server, then come back and copy this script."
				return nil
			}
			fp := ""
			if m.opt.HubFingerprint != nil {
				//the admin certificate's fingerprint is shown as AB:CD:...; the script and the pin use 64 plain lower case hex characters
				fp = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(m.opt.HubFingerprint()), ":", ""))
				//with the Dunree local CA the pin is the CA's: it stays the same when the server certificate is renewed
				if m.opt.PinFingerprint != nil {
					if pin := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(m.opt.PinFingerprint()), ":", "")); pin != "" {
						fp = pin
					}
				}
			}
			if fp == "" {
				info.Reason = "The Dunree page of the main server is not on https, so the backup server cannot check who it talks to. Start Dunree with -webui_tls, or link the servers by hand under Settings."
				return nil
			}
			if !reFP64.MatchString(fp) {
				info.Reason = "Dunree cannot read the fingerprint of its own certificate."
				return nil
			}
			port := m.adminPort()
			if port == "" {
				info.Reason = "Dunree does not know the port of its own page."
				return nil
			}
			host := mainAddr
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
			code, exp, err := m.MintJoinCodeFor(source)
			if err != nil {
				info.Reason = "The one-time link code could not be made: " + plainErr(err)
				return nil
			}
			info.Mode, info.ExpiresAt, info.MainURL = "follower", exp.Unix(), "https://"+host+":"+port
			return &vip.Link{Mode: "follower", Dirs: m.AutolinkDirs(), URL: info.MainURL, FP: fp, Code: code}
		}
	}}
}

// ---- state, restore ----

// HandleLinkState: GET /api/cluster/autolink/state
func (m *Manager) HandleLinkState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, "GET required")
		return
	}
	saved := m.loadSaved()
	out := map[string]any{
		"role":        m.Role(),
		"madePrimary": saved.MadePrimary,
		"linked":      m.Role() == RoleFollower && saved.JoinedAt > 0,
		"joinedAt":    saved.JoinedAt,
		"backup":      m.BackupInfo(),
		"codeLive":    m.JoinCodeLive(),
		"https":       m.opt.HubFingerprint != nil && m.opt.HubFingerprint() != "",
	}
	if res, ok := m.LastLinkResult(); ok {
		out["result"] = res
	}
	writeJSON(w, out)
}

// HandleLinkRestore: POST /api/cluster/autolink/restore puts the settings saved at linking time back.
func (m *Manager) HandleLinkRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, "POST required")
		return
	}
	m.link.opMu.Lock()
	err := m.RestoreLinkBackup()
	m.link.opMu.Unlock()
	if err != nil {
		writeErrFix(w, http.StatusConflict, capFirst(plainErr(err))+".", "Turn the link off first if this server still follows another one.")
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

// ---- probe: is this address a main server? ----

// PrimaryProbe is the answer of a check of a main server's address.
type PrimaryProbe struct {
	OK   bool   `json:"ok"`
	Kind string `json:"kind"` //primary, not-primary, fleet-port, unreachable, certificate, bad-address
	Text string `json:"text"`
	Fix  string `json:"fix,omitempty"`
}

func hostPort(raw string) (host, port string) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", ""
	}
	port = u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return u.Hostname(), port
}

// LooksLikeFleetPort reports whether a main server address ends in the Fleet
// port (8010 by default, or this server's own -fleet_port).
func (m *Manager) LooksLikeFleetPort(raw string) bool {
	_, port := hostPort(raw)
	if port == "8010" {
		return true
	}
	if m.opt.FleetPort != nil {
		if fp := strings.TrimSpace(m.opt.FleetPort()); fp != "" {
			_, p, err := net.SplitHostPort(fp)
			if err != nil {
				p = strings.TrimPrefix(fp, ":")
			}
			return p == port
		}
	}
	return false
}

const fleetPortText = "This address uses the Fleet port, which only Fleet nodes use. A follower needs the address of the main server's Dunree page: the one you open in your browser, usually port 8000."

// ProbePrimary asks the address whether it is a main server. It sends no
// secret: a main server answers 401 to a request without a token, anything
// else answers 404.
func (m *Manager) ProbePrimary(ctx context.Context, raw, fp string) PrimaryProbe {
	raw = strings.TrimSpace(raw)
	if validatePrimaryURL(raw) != nil {
		return PrimaryProbe{Kind: "bad-address", Text: "That is not an address Dunree can use.", Fix: "Write it like https://10.0.0.1:8000"}
	}
	fp = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(fp), ":", ""))
	fleet := m.LooksLikeFleetPort(raw)
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(raw, "/")+SnapshotPath, nil)
	if err != nil {
		return PrimaryProbe{Kind: "bad-address", Text: "That is not an address Dunree can use."}
	}
	cl := newPinnedClient(fp)
	cl.Timeout = 6 * time.Second
	resp, err := cl.Do(req)
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "pinned fingerprint"):
			return PrimaryProbe{Kind: "certificate", Text: "The main server showed a different certificate than the fingerprint you gave.", Fix: "Check the fingerprint on the main server's page, or clear it."}
		case strings.Contains(err.Error(), "x509") || strings.Contains(err.Error(), "certificate"):
			return PrimaryProbe{Kind: "certificate", Text: "This server cannot trust the main server's certificate.", Fix: "Paste the certificate fingerprint of the main server, or use the link scripts that do this for you."}
		}
		if fleet {
			return PrimaryProbe{Kind: "fleet-port", Text: fleetPortText, Fix: "Use the port of the main server's Dunree page instead."}
		}
		return PrimaryProbe{Kind: "unreachable", Text: "Nothing answered at that address.", Fix: "Check the address and that the main server is running."}
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusTooManyRequests:
		return PrimaryProbe{OK: true, Kind: "primary", Text: "This is a main server."}
	case http.StatusNotFound:
		if fleet {
			return PrimaryProbe{Kind: "fleet-port", Text: fleetPortText, Fix: "Use the port of the main server's Dunree page instead."}
		}
		return PrimaryProbe{Kind: "not-primary", Text: "Something answered, but it is not a main server. The server is not set to Primary yet, or this is the wrong port.", Fix: "On the main server, set the role to Primary. Then use the port of its Dunree page."}
	}
	return PrimaryProbe{Kind: "not-primary", Text: "The address answered, but not like a main server (HTTP " + strconv.Itoa(resp.StatusCode) + ").", Fix: "Check the address and port."}
}

// HandleLinkProbe: POST /api/cluster/autolink/probe  url=...  fp=...
func (m *Manager) HandleLinkProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, "POST required")
		return
	}
	if !probeLimiter.Allow(clientIP(r), m.opt.Now()) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		writeErr(w, "too many checks, wait a minute")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, vipMaxForm)
	if err := r.ParseForm(); err != nil {
		writeErr(w, "the request is too large or malformed")
		return
	}
	writeJSON(w, m.ProbePrimary(r.Context(), r.PostForm.Get("url"), r.PostForm.Get("fp")))
}

// HandleLinkLeave: POST /api/cluster/autolink/leave  [restore=1]. The same as the Turn off script's request, from the page.
func (m *Manager) HandleLinkLeave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, "POST required")
		return
	}
	m.link.opMu.Lock()
	msg, e := m.doLeave(linkRequest{Restore: r.PostFormValue("restore") == "1"})
	m.link.opMu.Unlock()
	if e != nil {
		writeErrFix(w, http.StatusConflict, e.msg, "")
		return
	}
	m.vipAudit(r, "cluster.link.leave", map[string]string{"restore": r.PostFormValue("restore")})
	writeJSON(w, map[string]any{"ok": true, "message": msg})
}
