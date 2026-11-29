package uptime

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"time"

	"github.com/TheTractorHacker/dunree/mod/destguard"
	"github.com/TheTractorHacker/dunree/mod/info/logger"
	"github.com/TheTractorHacker/dunree/mod/utils"
	"golang.org/x/net/publicsuffix"
)

// Create a new uptime monitor
func NewUptimeMonitor(config *Config) (*Monitor, error) {
	//Create new monitor object
	thisMonitor := Monitor{
		Config:          config,
		OnlineStatusLog: map[string][]*Record{},
		onlineTargets:   make([]*Target, len(config.Targets)),
		offlineTargets:  []*Target{},
		ranChecks:       map[string]bool{},
		stopCh:          make(chan struct{}),
	}

	// All targets start in the online list
	copy(thisMonitor.onlineTargets, config.Targets)

	if config.Logger == nil {
		//Use default fmt to log if logger is nil
		config.Logger, _ = logger.NewFmtLogger()
	}

	if config.Interval <= 0 {
		config.Interval = 300
	}

	if config.Store != nil {
		thisMonitor.hist = newHistory(config.Store, config.RetentionDays, thisMonitor.now, func(msg string, err error) {
			config.Logger.PrintAndLog(LOG_MODULE_NAME, msg, err)
		})
	}

	if len(config.Targets) > 0 {
		//Initialize the OnlineStatusLog map with the stored history (empty slices without a store)
		for _, target := range config.Targets {
			thisMonitor.OnlineStatusLog[target.ID] = thisMonitor.restore(target.ID)
		}
	}

	if config.OnlineStateNotify == nil {
		//Use default notify function if not provided
		config.OnlineStateNotify = defaultNotify
	}

	// Apply defaults for adaptive interval settings
	if config.OfflineCheckInterval <= 0 {
		config.OfflineCheckInterval = 30 // 30 seconds for offline targets
	}
	if config.OfflineCheckTimeout <= 0 {
		config.OfflineCheckTimeout = 5 // 5 seconds timeout for offline target checks
	}

	// Run initial check for all targets (via the online ticker path)
	thisMonitor.pingTargets(time.Duration(config.Interval)*time.Second, config.Targets, true)

	// Start the online target ticker
	onlineTicker := time.NewTicker(time.Duration(config.Interval) * time.Second)
	// Start the offline target ticker (faster interval)
	offlineTicker := time.NewTicker(time.Duration(config.OfflineCheckInterval) * time.Second)
	thisMonitor.wg.Add(1)
	go func() {
		defer thisMonitor.wg.Done()
		defer onlineTicker.Stop()
		defer offlineTicker.Stop()
		for {
			select {
			case <-onlineTicker.C:
				thisMonitor.masterPingTargets()
			case <-offlineTicker.C:
				thisMonitor.shadowPingTargets()
			case <-thisMonitor.stopCh:
				return
			}
		}
	}()

	thisMonitor.startHistoryWorker()

	return &thisMonitor, nil
}

func (m *Monitor) now() time.Time {
	if m.Config != nil && m.Config.Now != nil {
		return m.Config.Now()
	}
	return time.Now()
}

// restore returns the stored recent checks of a target as the in-memory log (never nil)
func (m *Monitor) restore(id string) []*Record {
	out := []*Record{}
	if m.hist == nil {
		return out
	}
	for _, r := range m.hist.loadRecent(id, m.Config.MaxRecordsStore) {
		r := r
		out = append(out, &r)
	}
	return out
}

// startHistoryWorker runs the batched flush and the downsampling / retention pass
func (m *Monitor) startHistoryWorker() {
	if m.hist == nil {
		return
	}
	flushEvery := m.Config.FlushInterval
	if flushEvery <= 0 {
		flushEvery = defaultFlushEvery
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		flush := time.NewTicker(flushEvery)
		defer flush.Stop()
		maint := time.NewTicker(maintenanceEvery)
		defer maint.Stop()
		startup := time.NewTimer(maintainStartDelay) //folds what an older run left behind, once the start-up burst is over
		defer startup.Stop()
		for {
			select {
			case <-startup.C:
				m.hist.Maintain()
			case <-flush.C:
				m.hist.Flush()
			case <-maint.C:
				m.hist.Maintain()
			case <-m.stopCh:
				return
			}
		}
	}()
}

// Flush writes the pending history to the database now
func (m *Monitor) Flush() error {
	if m == nil || m.hist == nil {
		return nil
	}
	return m.hist.Flush()
}

// Close stops the background workers and writes the pending history. Safe to call more than once.
func (m *Monitor) Close() {
	if m == nil {
		return
	}
	m.stopOnce.Do(func() { close(m.stopCh) })
	m.wg.Wait()
	m.Flush()
}

// RetentionDays is how long the history is kept
func (m *Monitor) RetentionDays() int {
	if m.hist == nil {
		return clampRetention(m.Config.RetentionDays)
	}
	return m.hist.getRetention()
}

// SetRetentionDays changes the retention and applies it in the background
func (m *Monitor) SetRetentionDays(days int) {
	if m.hist == nil {
		return
	}
	m.hist.setRetention(days)
	go m.hist.Maintain()
}

// HistoryStats reports what is stored in the database
func (m *Monitor) HistoryStats() HistoryStats {
	if m.hist == nil {
		return HistoryStats{Retention: m.RetentionDays()}
	}
	return m.hist.Stats(m.targetIDs())
}

// CleanupOrphanedHistory deletes the stored history of targets that are not monitored any more
// (removed or renamed sites) and returns how many targets that was. Memory is not touched.
func (m *Monitor) CleanupOrphanedHistory() (int, error) {
	if m.hist == nil {
		return 0, nil
	}
	return m.hist.RemoveOrphans(m.targetIDs())
}

// HourlyHistory is the hourly series of one target for the last days days
func (m *Monitor) HourlyHistory(id string, days int) []HourBucket {
	if m.hist == nil {
		return []HourBucket{}
	}
	return m.hist.Hourly(id, days)
}

func (m *Monitor) targetIDs() map[string]bool {
	m.targetMutex.Lock()
	defer m.targetMutex.Unlock()
	ids := make(map[string]bool, len(m.Config.Targets))
	for _, t := range m.Config.Targets {
		ids[t.ID] = true
	}
	return ids
}

// recordResult appends one check to the in-memory log (bounded by MaxRecordsStore) and queues it for
// the database. A clock that went backwards must not reorder the log: such a check takes the time of
// the previous one.
func (m *Monitor) recordResult(rec Record) {
	m.logMutex.Lock()
	defer m.logMutex.Unlock()
	thisRecords, ok := m.OnlineStatusLog[rec.ID]
	if n := len(thisRecords); n > 0 && rec.Timestamp < thisRecords[n-1].Timestamp {
		rec.Timestamp = thisRecords[n-1].Timestamp
	}
	if m.ranChecks == nil {
		m.ranChecks = map[string]bool{}
	}
	m.ranChecks[rec.ID] = true
	if m.hist != nil {
		m.hist.append(rec)
	}
	if !ok {
		m.OnlineStatusLog[rec.ID] = []*Record{&rec}
		return
	}
	thisRecords = append(thisRecords, &rec)
	if len(thisRecords) > m.Config.MaxRecordsStore {
		thisRecords = thisRecords[1:]
	}
	m.OnlineStatusLog[rec.ID] = thisRecords
}

// shadowPingTargets is a higher frequency check that only pings targets currently in the offline
// list using the offline timeout setting, these will not go into the online status log
func (m *Monitor) shadowPingTargets() {
	m.targetMutex.Lock()
	var targets []*Target = m.offlineTargets
	m.targetMutex.Unlock()
	m.pingTargets(time.Duration(m.Config.OfflineCheckTimeout)*time.Second, targets, false)
}

// masterPingTargets is the main check that pings all targets and updates the online status log,
// this is called by the main ticker and also externally after config changes
func (m *Monitor) masterPingTargets() {
	m.targetMutex.Lock()
	var targets []*Target = m.Config.Targets
	m.targetMutex.Unlock()
	m.pingTargets(5*time.Second, targets, true)

}

// pingTargets pings a list of targets with a given timeout and whether to log the results in the online status log
func (m *Monitor) pingTargets(timeout time.Duration, targets []*Target, requireOnlineStatusLog bool) {
	for _, target := range targets {
		if target.Protocol != "http" && target.Protocol != "https" {
			m.Config.Logger.PrintAndLog(LOG_MODULE_NAME, "Unknown protocol: "+target.Protocol, errors.New("unsupported protocol"))
			continue
		}

		// Run each check in a separate goroutine to avoid blocking
		go func(target *Target) {
			// Get online status and latency, and handle state transitions and logging accordingly
			// this also handle notifying the dynamic proxy to take down or bring up the upstream when state changes
			online, latency, statusCode := m.getWebsiteStatusWithLatency(target, timeout)
			now := m.now().Unix()
			thisRecord := Record{
				Timestamp:  now,
				ID:         target.ID,
				Name:       target.Name,
				URL:        buildHealthCheckURL(target.URL, target.HealthCheckURI),
				Protocol:   target.Protocol,
				Online:     online,
				StatusCode: statusCode,
				Latency:    latency,
			}

			if m.Config.Observer != nil {
				m.Config.Observer(target, thisRecord)
			}

			// Handle state transitions
			if !online && targetExistsInList(m.onlineTargets, target.ID) {
				// Was in online list but check failed -> move to offline list
				m.moveTargetToOffline(target)
				m.Config.Logger.PrintAndLog(LOG_MODULE_NAME, "Target "+target.Name+" ("+target.URL+") went offline, switching to fast check interval", nil)
			} else if online && targetExistsInList(m.offlineTargets, target.ID) {
				// Was in offline list but check succeeded -> move back to online list
				m.moveTargetToOnline(target)
				m.Config.Logger.PrintAndLog(LOG_MODULE_NAME, "Target "+target.Name+" ("+target.URL+") is back online, reverting to normal check interval", nil)
			}

			// Append record to the status log if required
			if requireOnlineStatusLog {
				m.recordResult(thisRecord)
			}
		}(target)
	}
}

// moveTargetToOffline moves a target from the online list to the offline list
func (m *Monitor) moveTargetToOffline(target *Target) {
	m.targetMutex.Lock()
	defer m.targetMutex.Unlock()
	m.onlineTargets = removeTargetFromList(m.onlineTargets, target.ID)
	m.offlineTargets = append(m.offlineTargets, target)
}

// moveTargetToOnline moves a target from the offline list to the online list
func (m *Monitor) moveTargetToOnline(target *Target) {
	m.targetMutex.Lock()
	defer m.targetMutex.Unlock()
	m.offlineTargets = removeTargetFromList(m.offlineTargets, target.ID)
	m.onlineTargets = append(m.onlineTargets, target)
}

// removeTargetFromList removes a target by ID from a list and returns the new list
func removeTargetFromList(list []*Target, id string) []*Target {
	for i, t := range list {
		if t.ID == id {
			return append(list[:i], list[i+1:]...)
		}
	}
	return list
}

func targetExistsInList(list []*Target, id string) bool {
	for _, t := range list {
		if t.ID == id {
			return true
		}
	}
	return false
}

// ExecuteUptimeCheck runs an immediate check on all targets (both online and offline).
// This is called externally after config changes.
func (m *Monitor) ExecuteUptimeCheck() {
	m.masterPingTargets()
}

func (m *Monitor) UpdateReocrdsAfterConfigChange() { // Populate the Record map with new targets, preserving existing records where possible
	m.logMutex.Lock()
	for _, target := range m.Config.Targets {
		if _, exists := m.OnlineStatusLog[target.ID]; !exists {
			m.OnlineStatusLog[target.ID] = m.restore(target.ID) //a site that comes back gets its history back
			delete(m.ranChecks, target.ID)
		}
	}

	// Clean up records for targets that no longer exist
	for id := range m.OnlineStatusLog {
		idExistsInNewTargets := false
		for _, target := range m.Config.Targets {
			if target.ID == id {
				idExistsInNewTargets = true
				break
			}
		}
		if !idExistsInNewTargets {
			delete(m.OnlineStatusLog, id)
			delete(m.ranChecks, id)
		}
	}
	m.logMutex.Unlock()
}

// SetTargets replaces the full target list atomically.
// New targets are placed in the online list; targets that were previously
// offline and still exist in the new set are kept in the offline list.
func (m *Monitor) SetTargets(newTargets []*Target) {
	m.targetMutex.Lock()
	defer m.targetMutex.Unlock()

	// Build a set of previously-offline target IDs
	offlineIDs := make(map[string]bool, len(m.offlineTargets))
	for _, t := range m.offlineTargets {
		offlineIDs[t.ID] = true
	}

	// Distribute new targets into online/offline lists
	var newOnline, newOffline []*Target
	for _, t := range newTargets {
		if offlineIDs[t.ID] {
			newOffline = append(newOffline, t)
		} else {
			newOnline = append(newOnline, t)
		}
	}

	if newOnline == nil {
		newOnline = []*Target{}
	}
	if newOffline == nil {
		newOffline = []*Target{}
	}

	m.onlineTargets = newOnline
	m.offlineTargets = newOffline
	m.Config.Targets = newTargets
	m.UpdateReocrdsAfterConfigChange()
}

func (m *Monitor) AddTargetToMonitor(target *Target) {
	// Add target to Config
	m.Config.Targets = append(m.Config.Targets, target)

	// New targets are assumed online
	m.targetMutex.Lock()
	m.onlineTargets = append(m.onlineTargets, target)
	m.targetMutex.Unlock()

	// Add target to OnlineStatusLog
	m.logMutex.Lock()
	m.OnlineStatusLog[target.ID] = m.restore(target.ID)
	delete(m.ranChecks, target.ID)
	m.logMutex.Unlock()
}

func (m *Monitor) RemoveTargetFromMonitor(targetId string) {
	// Remove target from Config
	for i, target := range m.Config.Targets {
		if target.ID == targetId {
			m.Config.Targets = append(m.Config.Targets[:i], m.Config.Targets[i+1:]...)
			break
		}
	}

	// Remove from both online and offline lists
	m.targetMutex.Lock()
	m.onlineTargets = removeTargetFromList(m.onlineTargets, targetId)
	m.offlineTargets = removeTargetFromList(m.offlineTargets, targetId)
	m.targetMutex.Unlock()

	// Remove target from OnlineStatusLog
	m.logMutex.Lock()
	delete(m.OnlineStatusLog, targetId)
	delete(m.ranChecks, targetId)
	m.logMutex.Unlock()
}

// Scan the config target. If a target exists in m.OnlineStatusLog no longer
// exists in m.Monitor.Config.Targets, it remove it from the log as well.
func (m *Monitor) CleanRecords() {
	// Create a set of IDs for all targets in the config
	targetIDs := make(map[string]bool)
	for _, target := range m.Config.Targets {
		targetIDs[target.ID] = true
	}

	// Iterate over all log entries and remove any that have a target ID that
	// is not in the set of current target IDs
	m.logMutex.Lock()
	for id := range m.OnlineStatusLog {
		_, idExistsInTargets := targetIDs[id]
		if !idExistsInTargets {
			delete(m.OnlineStatusLog, id)
			delete(m.ranChecks, id)
		}
	}
	m.logMutex.Unlock()
}

/*
	Web Interface Handler
*/

func (m *Monitor) HandleUptimeLogRead(w http.ResponseWriter, r *http.Request) {
	id, _ := utils.GetPara(r, "id")
	if id == "" {
		m.logMutex.RLock()
		js, _ := json.Marshal(m.OnlineStatusLog)
		m.logMutex.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write(js)
	} else {
		//Check if that id exists
		m.logMutex.RLock()
		log, ok := m.OnlineStatusLog[id]
		m.logMutex.RUnlock()
		if !ok {
			http.NotFound(w, r)
			return
		}

		js, _ := json.MarshalIndent(log, "", " ")
		w.Header().Set("Content-Type", "application/json")
		w.Write(js)
	}

}

/*
	Utilities
*/

// Get website stauts with latency given URL, return is conn succ and its latency and status code
func (m *Monitor) getWebsiteStatusWithLatency(target *Target, timeout time.Duration) (bool, int64, int) {
	start := time.Now().UnixNano() / int64(time.Millisecond)
	checkURL := buildHealthCheckURL(target.URL, target.HealthCheckURI)
	statusCode, err := m.getWebsiteStatus(checkURL, target.SkipTlsValidation, timeout)
	end := time.Now().UnixNano() / int64(time.Millisecond)
	if err != nil {
		if m.Config.Verbal {
			m.Config.Logger.PrintAndLog(LOG_MODULE_NAME, "Ping upstream timeout. Assume offline", err)
		}

		// Check if this is the first record
		// sometime after startup the first check may fail due to network issues
		// we will log it as failed but not notify dynamic proxy to take down the upstream
		m.logMutex.RLock()
		_, ok := m.OnlineStatusLog[target.ID]
		ranBefore := m.ranChecks[target.ID] //checks restored from the database do not count: this process has not seen the target yet
		m.logMutex.RUnlock()
		if !ok || !ranBefore {
			return false, 0, 0
		}

		// Otherwise assume offline
		m.Config.OnlineStateNotify(target.URL, false)
		return false, 0, 0
	}

	diff := end - start
	m.Config.OnlineStateNotify(target.URL, true)
	return specFor(target).Match(statusCode), diff, statusCode

}

func (m *Monitor) getWebsiteStatus(url string, skipTLSVerification bool, timeout time.Duration) (int, error) {
	// Create a one-time use cookie jar to store cookies
	jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	if err != nil {
		return 0, err
	}

	// Need to explicitly disable keep-alives and set a short idle connection timeout to avoid hanging connections
	// See #1241 for details
	transport := &http.Transport{
		DisableKeepAlives: true,
		IdleConnTimeout:   15 * time.Second,
	}
	restricted := destguard.Restricting() //opt-in destination restriction, see mod/destguard
	if restricted {
		//Resolve once, check, dial the checked address; redirects go through the same dialer
		transport.DialContext = destguard.DialContext
	}
	if skipTLSVerification {
		transport.TLSClientConfig = utils.InsecureUpstreamTLSConfig("")
		transport.DialTLS = func(network, addr string) (net.Conn, error) {
			cfg := utils.InsecureUpstreamTLSConfig("")
			if host, _, err := net.SplitHostPort(addr); err == nil && net.ParseIP(host) == nil {
				cfg.ServerName = host //keep SNI: tls.Dial derives it from addr, a custom config must set it
			}
			if restricted {
				raw, err := destguard.DialContext(context.Background(), network, addr)
				if err != nil {
					return nil, err
				}
				tc := tls.Client(raw, cfg)
				if err := tc.Handshake(); err != nil {
					raw.Close()
					return nil, err
				}
				return tc, nil
			}
			return tls.Dial(network, addr, cfg)
		}
	}

	client := http.Client{
		Jar:       jar,
		Timeout:   timeout,
		Transport: transport,
	}

	req, reqErr := http.NewRequest("GET", url, nil)
	if reqErr != nil {
		//A malformed target (e.g. "not a host!!") must not crash the monitor
		return 0, reqErr
	}
	req.Header = http.Header{
		"User-Agent": {uptimeUserAgent()},
	}

	resp, err := client.Do(req)
	if err != nil {
		//Try replace the http with https and vise versa
		rewriteURL := ""
		if strings.Contains(url, "https://") {
			rewriteURL = strings.ReplaceAll(url, "https://", "http://")
		} else if strings.Contains(url, "http://") {
			rewriteURL = strings.ReplaceAll(url, "http://", "https://")
		}

		if m.Config.Verbal {
			m.Config.Logger.PrintAndLog(LOG_MODULE_NAME, fmt.Sprintf("Error pinging %s: %v, try swapping protocol to %s", url, err, rewriteURL), err)
		}

		req, reqErr = http.NewRequest("GET", rewriteURL, nil)
		if reqErr != nil {
			return 0, reqErr
		}
		req.Header = http.Header{
			"User-Agent": {uptimeUserAgent()},
		}

		resp, err = client.Do(req)
		if err != nil {
			if strings.Contains(err.Error(), "http: server gave HTTP response to HTTPS client") {
				//Invalid downstream reverse proxy settings, but it is online
				//return SSL handshake failed
				return 525, nil
			}
			return 0, err
		}
	}
	defer resp.Body.Close()
	// Drain the response body so OS close the connection with FIN instead of RST
	io.Copy(io.Discard, resp.Body)
	status_code := resp.StatusCode
	return status_code, nil
}

// buildHealthCheckURL joins a base URL (e.g. "http://host:port") with an
// optional health-check URI path (e.g. "/identity"). If the URI is empty,
// the base URL is returned unchanged. The URI is sanitized so users can
// enter "identity", "/identity" or "/identity?token=foo" indifferently.
func buildHealthCheckURL(baseURL, uri string) string {
	uri = strings.TrimSpace(uri)
	if uri == "" {
		return baseURL
	}
	// Strip trailing slashes from base, ensure leading slash on uri
	base := strings.TrimRight(baseURL, "/")
	if !strings.HasPrefix(uri, "/") {
		uri = "/" + uri
	}
	return base + uri
}

// statusMeansReachable decides whether an HTTP answer to the health check proves the
// upstream is up. Any answer does, apart from the gateway style failures: a login
// protected app that answers 401/403, a virtual host that answers 404 or 421 for
// "/" and an HTTP service reached over HTTPS (525) are all running and reachable, they
// just do not like the probe. Listing them as offline made working backends look dead
// on the dashboard and fired false "went offline" notifications. The status code stays
// in the record so the operator can still see it.
func statusMeansReachable(code int) bool {
	switch code {
	case 0:
		return false
	case 502, 503, 504, 521, 522, 523, 524:
		return false
	}
	return code >= 100 && code < 600
}
