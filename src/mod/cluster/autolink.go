package cluster

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

/*
	Automatic linking of two servers (docs/cluster/autolink.md).

	The floating IP scripts can make the main server a Primary and the backup
	server a Follower. Dunree never runs anything and never opens a network
	endpoint that works without proof: the scripts drop small request files
	into a private folder (<conf>/.cluster/autolink, mode 0700) and Dunree
	picks them up. The backup server hands over a single use, short lived join
	code that the main server made; the cluster secret is then sent over TLS
	pinned to the main server's certificate, sealed under a key made from the
	code, so it never travels in the clear and never sits in a script.
*/

const (
	// JoinPath is served on the admin port outside the session layer. It answers 404
	// unless this node is the Primary and a join code is live.
	JoinPath = "/api/cluster/join"

	autolinkDirName   = "autolink"
	autolinkStateFile = "autolink.json"
	autolinkResult    = "result.json"
	joinCodePrefix    = "DJ1-"
	joinCodeChars     = 26
	joinCodeTTL       = 15 * time.Minute
	joinCodeReuse     = 3 * time.Minute //an existing code with more time than this is shown again instead of making a new one
	joinWrongPerMin   = 30              //wrong proofs from the expected address, per minute: past this the join answers 429 (the code is NOT cancelled)
	linkJoinRate      = 10              //requests per client IP per minute
	maxJoinBody       = 1 << 10
	linkRequestMaxAge = 10 * time.Minute
	linkRequestMax    = 2048
	linkPollEvery     = 2 * time.Second
)

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var (
	reJoinCode = regexp.MustCompile(`^DJ1-[0-9A-HJKMNP-TV-Z]{26}$`)
	reLinkRID  = regexp.MustCompile(`^[0-9a-f]{12}$`)
	reFP64     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reHexNonce = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// Codes of a link outcome (result.json).
const (
	linkOK = "ok"
)

// linkRequest is the content of a request file.
type linkRequest struct {
	V       int    `json:"v"`
	Action  string `json:"action"`
	RID     string `json:"rid"`
	URL     string `json:"url,omitempty"`
	FP      string `json:"fp,omitempty"`
	Code    string `json:"code,omitempty"`
	Restore bool   `json:"restore,omitempty"`
}

// LinkResult is written to result.json. It never holds a secret or a code.
type LinkResult struct {
	V       int    `json:"v"`
	RID     string `json:"rid"`
	Action  string `json:"action"`
	Status  string `json:"status"` //ok or error
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
	At      int64  `json:"at"`
}

// linkState is the node-local record of what the link did (state file, 0600).
type linkSaved struct {
	MadePrimary bool   `json:"madePrimary,omitempty"`
	JoinedAt    int64  `json:"joinedAt,omitempty"`
	Backup      string `json:"backup,omitempty"` //file name inside .cluster/backups
	PrevRole    string `json:"prevRole,omitempty"`
	PrevSecret  string `json:"prevSecret,omitempty"`
}

type linkState struct {
	mu      sync.Mutex //guards the code
	code    string
	bind    string //address of the backup server the code was made for ("" = any, only the tests)
	exp     time.Time
	wrong   []time.Time //recent wrong proofs from the expected address
	limiter *RateLimiter

	opMu       sync.Mutex         //one request at a time (the tick, leave, restore)
	savedMu    sync.Mutex         //guards autolink.json
	syncCancel context.CancelFunc //stops the first sync after linking
	syncWG     sync.WaitGroup     //Stop waits for the first sync, so nothing writes after the server is stopped
}

// reset drops the join code and stops a running first sync: called when the
// role changes, on leave and on stop.
func (l *linkState) reset() {
	l.mu.Lock()
	l.code, l.bind, l.exp, l.wrong = "", "", time.Time{}, nil
	cancel := l.syncCancel
	l.syncCancel = nil
	l.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func newLinkState() *linkState {
	return &linkState{limiter: NewRateLimiter(linkJoinRate, time.Minute)}
}

func (m *Manager) autolinkDir() string {
	return filepath.Join(m.opt.ConfDir, StateDirName, autolinkDirName)
}

func (m *Manager) backupsDir() string { return filepath.Join(m.opt.ConfDir, StateDirName, "backups") }

func (m *Manager) autolinkStatePath() string {
	return filepath.Join(m.opt.ConfDir, StateDirName, autolinkStateFile)
}

// EnsureAutolinkDir creates the private request folder (0700).
func (m *Manager) EnsureAutolinkDir() error {
	if err := os.MkdirAll(m.autolinkDir(), 0o700); err != nil {
		return err
	}
	return os.Chmod(m.autolinkDir(), 0o700)
}

// AutolinkDirs lists the request folders a script may use: the one of this
// server first, then the standard install locations (the script runs on the
// OTHER server, whose Dunree usually sits in the same place).
func (m *Manager) AutolinkDirs() []string {
	out := []string{}
	seen := map[string]bool{}
	add := func(p string) {
		if p != "" && !seen[p] && reLinkDir.MatchString(p) {
			seen[p] = true
			out = append(out, p)
		}
	}
	if abs, err := filepath.Abs(m.autolinkDir()); err == nil {
		add(filepath.ToSlash(abs))
	}
	for _, base := range []string{"/opt/dunree/conf", "/var/lib/dunree/conf", "/etc/dunree/conf"} {
		add(base + "/" + StateDirName + "/" + autolinkDirName)
	}
	return out
}

var reLinkDir = regexp.MustCompile(`^(/[A-Za-z0-9._+-]+)+$`)

func (m *Manager) loadSaved() linkSaved {
	var s linkSaved
	if b, err := os.ReadFile(m.autolinkStatePath()); err == nil {
		json.Unmarshal(b, &s)
	}
	return s
}

func (m *Manager) saveSaved(s linkSaved) {
	b, err := json.Marshal(s)
	if err != nil {
		return
	}
	m.link.savedMu.Lock()
	defer m.link.savedMu.Unlock()
	p := m.autolinkStatePath()
	os.MkdirAll(filepath.Dir(p), 0o700)
	tmp := p + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		if os.Rename(tmp, p) != nil {
			os.Remove(tmp)
		}
	}
}

// ---- join code (Primary side, memory only) ----

func newJoinCode() (string, error) {
	b := make([]byte, joinCodeChars)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.WriteString(joinCodePrefix)
	for _, c := range b {
		sb.WriteByte(crockford[c&31])
	}
	return sb.String(), nil
}

// MintJoinCode returns a live join code of this Primary (a new one, or the
// current one while it has more than a few minutes left). The code lives in
// memory only: a restart cancels it.
func (m *Manager) MintJoinCode() (string, time.Time, error) { return m.MintJoinCodeFor("") }

// sameNet reports whether two addresses are the same, or in the same /24
// (IPv4) or /64 (IPv6): the backup server may reach the main server from
// another address of its own network.
func sameNet(a, b string) bool {
	x, err1 := netip.ParseAddr(strings.TrimSpace(a))
	y, err2 := netip.ParseAddr(strings.TrimSpace(b))
	if err1 != nil || err2 != nil {
		return false
	}
	x, y = x.Unmap(), y.Unmap()
	if x.Is4() != y.Is4() {
		return false
	}
	bits := 64
	if x.Is4() {
		bits = 24
	}
	px, err1 := x.Prefix(bits)
	py, err2 := y.Prefix(bits)
	return err1 == nil && err2 == nil && px == py
}

// MintJoinCodeFor is MintJoinCode for the backup server at address bind: only
// a request that comes from that address (or its /24) can use the code.
func (m *Manager) MintJoinCodeFor(bind string) (string, time.Time, error) {
	if m.Role() != RolePrimary {
		return "", time.Time{}, errors.New("this server is not the main server yet")
	}
	l := m.link
	l.mu.Lock()
	defer l.mu.Unlock()
	now := m.opt.Now()
	if l.code != "" && l.bind == bind && l.exp.Sub(now) > joinCodeReuse {
		return l.code, l.exp, nil
	}
	c, err := newJoinCode()
	if err != nil {
		return "", time.Time{}, err
	}
	l.code, l.bind, l.exp, l.wrong = c, bind, now.Add(joinCodeTTL), nil
	return c, l.exp, nil
}

// JoinCodeLive reports whether a join code can still be used.
func (m *Manager) JoinCodeLive() bool {
	l := m.link
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.code != "" && m.opt.Now().Before(l.exp)
}

func joinProof(code, nonce, node string) string {
	h := hmac.New(sha256.New, DeriveKey(code, "join-proof", 32))
	h.Write([]byte("dunree-join-v1|" + nonce + "|" + node))
	return hex.EncodeToString(h.Sum(nil))
}

func joinAEAD(code, nonce string) (cipher.AEAD, error) {
	b, err := aes.NewCipher(DeriveKey(code, "join-seal|"+nonce, 32))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func joinAAD(nonce, node string) []byte { return []byte("dunree-join-v1|" + nonce + "|" + node) }

type joinReq struct {
	V     int    `json:"v"`
	Node  string `json:"node"`
	Nonce string `json:"nonce"`
	Proof string `json:"proof"`
}

type joinResp struct {
	V      int    `json:"v"`
	Sealed string `json:"sealed"`
}

// handleJoin serves POST /api/cluster/join. Everything but a correct proof of
// a live code looks like an unknown path.
func (m *Manager) handleJoin(w http.ResponseWriter, r *http.Request) {
	if m.Role() != RolePrimary || !m.JoinCodeLive() {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	now := m.opt.Now()
	ip := clientIP(r)
	if !m.link.limiter.Allow(ip, now) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxJoinBody+1))
	var req joinReq
	if err != nil || len(body) > maxJoinBody || json.Unmarshal(body, &req) != nil ||
		req.V != 1 || !reHexNonce.MatchString(req.Nonce) || !nodeIDPattern.MatchString(req.Node) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	l := m.link
	l.mu.Lock()
	if l.code == "" || !now.Before(l.exp) {
		l.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	if l.bind != "" && !sameNet(l.bind, ip) {
		//the code was made for another server: it looks like no code is live
		l.mu.Unlock()
		m.Emit("link.refused", SevWarn, "", "A link request came from "+trunc(ip, 45)+", not from the backup server the code was made for")
		http.NotFound(w, r)
		return
	}
	recent := l.wrong[:0]
	for _, t := range l.wrong {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	l.wrong = recent
	if len(l.wrong) >= joinWrongPerMin {
		l.mu.Unlock()
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	want := joinProof(l.code, req.Nonce, req.Node)
	if subtle.ConstantTimeCompare([]byte(want), []byte(strings.ToLower(req.Proof))) != 1 {
		//a wrong proof never cancels the code: 130 bits do not need a lockout, and a stranger must not be able to cancel linking
		l.wrong = append(l.wrong, now)
		l.mu.Unlock()
		m.Emit("link.refused", SevWarn, "", "A server tried to link with a wrong code")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	code := l.code
	l.code, l.bind = "", "" //single use: gone before the answer leaves
	l.mu.Unlock()

	gcm, err := joinAEAD(code, req.Nonce)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	iv := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sealed := gcm.Seal(iv, iv, []byte(m.secret()), joinAAD(req.Nonce, req.Node))
	m.Emit("link.joined", SevInfo, req.Node, "A backup server linked to this server with a one-time code")
	m.FlushEvents()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(joinResp{V: 1, Sealed: base64.StdEncoding.EncodeToString(sealed)})
}

// JoinHandler returns the handler for JoinPath (mount it next to SyncHandler).
func (m *Manager) JoinHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(JoinPath, m.handleJoin)
	return mux
}

// ---- join client (Follower side) ----

// Plain failures of the exchange; the text is what the person sees.
var (
	errJoinNeedTLS   = errors.New("the address of the main server must start with https:// and come with its certificate fingerprint")
	errJoinUnreach   = errors.New("this server cannot reach the main server at that address")
	errJoinCert      = errors.New("the main server showed a different certificate than expected, so nothing was sent")
	errJoinNotFound  = errors.New("the main server did not answer to the link code: the code expired, was used or was cancelled (someone else may have used it), or the address or port is wrong")
	errJoinRejected  = errors.New("the main server did not accept the code")
	errJoinRate      = errors.New("the main server asked this server to slow down")
	errJoinBadAnswer = errors.New("the answer of the main server could not be read")
)

// parseLinkURL checks a main server address of a link request and returns it
// without path, query or credentials.
func parseLinkURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errJoinNeedTLS
	}
	return "https://" + u.Host, nil
}

func (m *Manager) joinExchange(ctx context.Context, base, fp, code string) (string, error) {
	if !reFP64.MatchString(fp) || !reJoinCode.MatchString(code) {
		return "", errJoinNeedTLS
	}
	nb := make([]byte, 16)
	if _, err := rand.Read(nb); err != nil {
		return "", err
	}
	nonce := hex.EncodeToString(nb)
	body, _ := json.Marshal(joinReq{V: 1, Node: m.opt.NodeID, Nonce: nonce, Proof: joinProof(code, nonce, m.opt.NodeID)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+JoinPath, bytes.NewReader(body))
	if err != nil {
		return "", errJoinNeedTLS
	}
	req.Header.Set("Content-Type", "application/json")
	cl := newPinnedClient(fp)
	cl.Timeout = 20 * time.Second
	resp, err := cl.Do(req)
	if err != nil {
		if strings.Contains(err.Error(), "pinned fingerprint") {
			return "", errJoinCert
		}
		return "", errJoinUnreach
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return "", errJoinNotFound
	case http.StatusUnauthorized, http.StatusForbidden:
		return "", errJoinRejected
	case http.StatusTooManyRequests:
		return "", errJoinRate
	default:
		return "", fmt.Errorf("the main server answered with an error (HTTP %d)", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	var jr joinResp
	if err != nil || json.Unmarshal(raw, &jr) != nil || jr.V != 1 {
		return "", errJoinBadAnswer
	}
	sealed, err := base64.StdEncoding.DecodeString(jr.Sealed)
	gcm, gerr := joinAEAD(code, nonce)
	if err != nil || gerr != nil || len(sealed) <= gcm.NonceSize() {
		return "", errJoinBadAnswer
	}
	plain, err := gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], joinAAD(nonce, m.opt.NodeID))
	if err != nil || ValidateSecret(string(plain)) != nil {
		return "", errJoinBadAnswer
	}
	return string(plain), nil
}

// ---- backup of the follower's own settings, before the first sync ----

func (m *Manager) linkRoots() []string {
	return append(managedRoots(true, true), haRoot, webUICARoot)
}

// backupBeforeJoin saves everything a sync could replace (and cluster.json)
// as a tar.gz (0600) and returns its file name.
func (m *Manager) backupBeforeJoin() (string, error) {
	p, err := collectRoots(m.opt.ConfDir, m.linkRoots())
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	put := func(name string, mode uint32, data []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: int64(mode & 0o777), Size: int64(len(data)), ModTime: m.opt.Now(), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	for _, f := range p.Files {
		if err := put(f.Path, f.Mode, f.Data); err != nil {
			return "", err
		}
	}
	if b, err := os.ReadFile(m.configPath()); err == nil {
		if err := put(configFileName, 0o600, b); err != nil {
			return "", err
		}
	}
	if err := tw.Close(); err != nil {
		return "", err
	}
	if err := gz.Close(); err != nil {
		return "", err
	}
	if err := os.MkdirAll(m.backupsDir(), 0o700); err != nil {
		return "", err
	}
	name := "before-link-" + BackupTag(m.opt.Now()) + ".tar.gz"
	if err := os.WriteFile(filepath.Join(m.backupsDir(), name), buf.Bytes(), 0o600); err != nil {
		return "", err
	}
	return name, nil
}

// readBackup turns a backup file back into a payload (and the old cluster.json).
func (m *Manager) readBackup(name string) (*Payload, []byte, error) {
	if name == "" || name != filepath.Base(name) {
		return nil, nil, errors.New("no saved settings")
	}
	f, err := os.Open(filepath.Join(m.backupsDir(), name))
	if err != nil {
		return nil, nil, errors.New("the saved settings file is gone")
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, nil, err
	}
	tr := tar.NewReader(io.LimitReader(gz, MaxSnapshotBytes))
	p := &Payload{Roots: m.linkRoots()}
	var cfg []byte
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return nil, nil, err
		}
		if h.Name == configFileName {
			cfg = data
			continue
		}
		p.Files = append(p.Files, FileEntry{Path: h.Name, Mode: uint32(h.Mode), Data: data})
	}
	p.ContentHash = HashFiles(p.Files)
	return p, cfg, nil
}

// LinkBackup describes the saved copy of this server's own settings.
type LinkBackup struct {
	Exists bool  `json:"exists"`
	At     int64 `json:"at,omitempty"`
}

// BackupInfo reports the settings saved when this server was linked.
func (m *Manager) BackupInfo() LinkBackup {
	s := m.loadSaved()
	if s.Backup == "" {
		return LinkBackup{}
	}
	fi, err := os.Stat(filepath.Join(m.backupsDir(), s.Backup))
	if err != nil {
		return LinkBackup{}
	}
	return LinkBackup{Exists: true, At: fi.ModTime().Unix()}
}

// RestoreLinkBackup puts the settings saved at linking time back (the server
// must be standalone) and restarts Dunree through Reload.
func (m *Manager) RestoreLinkBackup() error {
	if m.Role() != RoleStandalone {
		return errors.New("turn the link off first, then restore the saved settings")
	}
	s := m.loadSaved()
	p, _, err := m.readBackup(s.Backup)
	if err != nil {
		return err
	}
	ap := &Applier{ConfDir: m.opt.ConfDir}
	applied, err := ap.ApplyPayload(p, BackupTag(m.opt.Now()))
	if err != nil {
		return fmt.Errorf("the saved settings could not be put back, nothing was changed: %w", err)
	}
	m.mu.Lock()
	m.status = followerStatus{}
	m.saveStatusLocked()
	m.mu.Unlock()
	s.Backup, s.PrevRole, s.PrevSecret = "", "", ""
	m.saveSaved(s)
	m.Emit("link.restored", SevInfo, "", "The settings this server had before it was linked were put back")
	if m.opt.Reload != nil {
		if err := m.opt.Reload(); err != nil {
			applied.Rollback()
			return fmt.Errorf("could not restart, the old state was kept: %w", err)
		}
	}
	return nil
}

// ---- request files ----

func (m *Manager) writeResult(r LinkResult) {
	r.V = 1
	r.At = m.opt.Now().Unix()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.Encode(r)
	p := filepath.Join(m.autolinkDir(), autolinkResult)
	tmp := p + ".tmp"
	if os.WriteFile(tmp, buf.Bytes(), 0o600) == nil {
		os.Rename(tmp, p)
	}
}

// LastLinkResult returns the outcome of the last request, if any.
func (m *Manager) LastLinkResult() (LinkResult, bool) {
	var r LinkResult
	b, err := os.ReadFile(filepath.Join(m.autolinkDir(), autolinkResult))
	if err != nil || json.Unmarshal(b, &r) != nil {
		return r, false
	}
	return r, true
}

// AutolinkTick looks for request files once. The background loop calls it
// every two seconds and once at start.
func (m *Manager) AutolinkTick() {
	if !dirTrusted(m.autolinkDir()) {
		return
	}
	m.link.opMu.Lock()
	defer m.link.opMu.Unlock()
	for _, name := range []string{"leave", "primary", "join"} {
		m.consumeRequest(name)
	}
}

func (m *Manager) consumeRequest(name string) {
	p := filepath.Join(m.autolinkDir(), name+".request")
	fi, err := os.Lstat(p)
	if err != nil {
		return
	}
	bad := func(code, msg string) {
		os.Remove(p)
		m.writeResult(LinkResult{Action: name, Status: "error", Code: code, Message: msg})
	}
	switch {
	case !fi.Mode().IsRegular():
		bad("bad-file", "The request file was ignored because it is not a plain file.")
		return
	case fi.Mode().Perm()&0o077 != 0:
		bad("bad-file", "The request file was ignored because other users could read it.")
		return
	case !ownerTrusted(fi):
		bad("bad-file", "The request file was ignored because it does not belong to the administrator.")
		return
	case fi.Size() > linkRequestMax:
		bad("bad-file", "The request file was ignored because it is too large.")
		return
	}
	if age := m.opt.Now().Sub(fi.ModTime()); age > linkRequestMaxAge || age < -time.Minute {
		bad("expired", "The request was older than 10 minutes and was ignored. Run the script again.")
		return
	}
	raw, err := os.ReadFile(p)
	os.Remove(p) //gone before anything is done with it
	if err != nil || len(raw) > linkRequestMax {
		m.writeResult(LinkResult{Action: name, Status: "error", Code: "bad-file", Message: "The request file could not be read."})
		return
	}
	var req linkRequest
	if json.Unmarshal(raw, &req) != nil || req.V != 1 || req.Action != name || !reLinkRID.MatchString(req.RID) {
		m.writeResult(LinkResult{Action: name, Status: "error", Code: "bad-file", Message: "The request was not understood. Make a new script on the Dunree page."})
		return
	}
	res := LinkResult{RID: req.RID, Action: name}
	var rerr *linkErr
	switch name {
	case "primary":
		res.Message, rerr = m.doPrimary()
	case "join":
		res.Message, rerr = m.doJoin(req)
	case "leave":
		res.Message, rerr = m.doLeave(req)
	}
	if rerr != nil {
		res.Status, res.Code, res.Message = "error", rerr.code, rerr.msg
	} else {
		res.Status, res.Code = linkOK, linkOK
	}
	m.writeResult(res)
}

type linkErr struct{ code, msg string }

func lerr(code, msg string) *linkErr { return &linkErr{code, msg} }

func (m *Manager) busyRole() *linkErr {
	switch m.Role() {
	case RoleHub, RoleNode:
		return lerr("busy", "This server is part of a Fleet. Leave the Fleet first, then run the script again.")
	}
	return nil
}

func (m *Manager) doPrimary() (string, *linkErr) {
	if e := m.busyRole(); e != nil {
		return "", e
	}
	switch m.Role() {
	case RolePrimary:
		return "This server already is the main server. Nothing changed.", nil
	case RoleFollower:
		return "", lerr("busy", "This server follows another server. Turn that off first, then run the script again.")
	}
	m.link.reset()
	role := RolePrimary
	u := ConfigUpdate{Role: &role}
	if m.secret() == "" {
		s, err := GenerateSecret()
		if err != nil {
			return "", lerr("failed", "Dunree could not make a secret for the link.")
		}
		u.Secret = &s
	}
	if err := m.Update(u); err != nil {
		return "", lerr("failed", "Dunree could not make this server the main server: "+plainErr(err))
	}
	s := m.loadSaved()
	s.MadePrimary = true
	m.saveSaved(s)
	m.Emit("link.primary", SevInfo, "", "This server was made the main server by the floating IP script")
	return "This server is the main server now.", nil
}

func plainErr(err error) string {
	t := strings.NewReplacer(`"`, "'", "\\", "/", "<", "", ">", "", "&", "and").Replace(err.Error())
	if len(t) > 160 {
		t = t[:160]
	}
	return t
}

func (m *Manager) backupFileExists(name string) bool {
	if name == "" || name != filepath.Base(name) {
		return false
	}
	_, err := os.Stat(filepath.Join(m.backupsDir(), name))
	return err == nil
}

func (m *Manager) doJoin(req linkRequest) (string, *linkErr) {
	if e := m.busyRole(); e != nil {
		return "", e
	}
	if m.Role() == RolePrimary {
		return "", lerr("busy", "This server is the main server, so it cannot follow another one. Run the main server script here and the backup script on the other server.")
	}
	if m.secretFlag {
		return "", lerr("secret-locked", "This server was started with a fixed cluster secret (-cluster_secret), so it cannot take the main server's secret.")
	}
	base, err := parseLinkURL(req.URL)
	if err != nil {
		return "", lerr("bad-address", capFirst(err.Error())+".")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	secret, err := m.joinExchange(ctx, base, strings.ToLower(req.FP), req.Code)
	if err != nil {
		code := "failed"
		switch err {
		case errJoinCert:
			code = "certificate"
		case errJoinNotFound, errJoinRejected:
			code = "code"
		case errJoinUnreach:
			code = "unreachable"
		}
		return "", lerr(code, capFirst(plainErr(err))+".")
	}
	saved := m.loadSaved()
	if !m.backupFileExists(saved.Backup) {
		//the first link of this server keeps what it had; linking again (also after a leave without restore)
		//keeps that first copy, so "put my old settings back" always means the real originals
		name, err := m.backupBeforeJoin()
		if err != nil {
			return "", lerr("backup", "Dunree could not save this server's current settings first, so it did not link. Check that the conf folder is writable.")
		}
		saved.Backup = name
		saved.PrevRole = m.Role()
		saved.PrevSecret = m.secret()
	}
	role, fp := RoleFollower, strings.ToLower(req.FP)
	if err := m.Update(ConfigUpdate{Role: &role, Secret: &secret, PrimaryURL: &base, PrimaryFingerprint: &fp}); err != nil {
		return "", lerr("failed", "Dunree could not link this server: "+plainErr(err))
	}
	saved.JoinedAt = m.opt.Now().Unix()
	m.saveSaved(saved)
	m.Emit("link.follower", SevInfo, "", "This server was linked to the main server and copies its settings")
	m.FlushEvents()
	syncCtx, syncCancel := context.WithTimeout(context.Background(), 90*time.Second)
	m.link.mu.Lock()
	if m.link.syncCancel != nil {
		m.link.syncCancel()
	}
	m.link.syncCancel = syncCancel
	m.link.mu.Unlock()
	m.link.syncWG.Add(1)
	go func() {
		defer m.link.syncWG.Done()
		defer syncCancel()
		if err := m.SyncOnce(syncCtx, true); err != nil {
			m.opt.Logf("[cluster] first sync after linking failed: %v", err)
		}
	}()
	return "This server follows the main server now. Its settings are being copied.", nil
}

func (m *Manager) doLeave(req linkRequest) (string, *linkErr) {
	if e := m.busyRole(); e != nil {
		return "", e
	}
	saved := m.loadSaved()
	switch m.Role() {
	case RoleStandalone:
		return "This server already runs on its own. Nothing changed.", nil
	case RolePrimary:
		if !saved.MadePrimary {
			return "", lerr("kept", "This server was made the main server by hand, so it stays that way. Change it under Cluster, Settings.")
		}
	}
	role, empty := RoleStandalone, ""
	u := ConfigUpdate{Role: &role, PrimaryURL: &empty, PrimaryFingerprint: &empty}
	if saved.PrevRole != "" && saved.PrevSecret == "" && !m.secretFlag {
		u.ClearSecret = true
	} else if saved.PrevSecret != "" && !m.secretFlag {
		ps := saved.PrevSecret
		u.Secret = &ps
	}
	m.link.reset() //no code and no first sync outlive the follower role
	if err := m.Update(u); err != nil {
		return "", lerr("failed", "Dunree could not turn the link off: "+plainErr(err))
	}
	m.link.reset()
	saved.MadePrimary = false
	saved.JoinedAt = 0
	m.saveSaved(saved)
	m.mu.Lock()
	m.status = followerStatus{}
	m.saveStatusLocked()
	m.mu.Unlock()
	m.Emit("link.left", SevInfo, "", "This server runs on its own again")
	msg := "This server runs on its own again."
	if req.Restore && saved.Backup != "" {
		if err := m.RestoreLinkBackup(); err != nil {
			return msg + " The saved settings could not be put back: " + plainErr(err), nil
		}
		return msg + " The settings it had before were put back.", nil
	}
	if saved.Backup != "" {
		msg += " Its old settings are saved and can be put back on the Cluster page."
	}
	return msg, nil
}

func capFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
