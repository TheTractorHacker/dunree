package streamproxy

import (
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/TheTractorHacker/dunree/mod/utils"
	"github.com/google/uuid"
)

/*
	Game server API

	GET  /api/streamprox/game/presets         the preset list
	POST /api/streamprox/game/add             create the rules of a preset (one per port)
	GET  /api/streamprox/stats?uuid=          statistics of one rule
	GET  /api/streamprox/stats/summary        a few numbers per rule, for the list
	POST /api/streamprox/stats/reset?uuid=    start the counters of a rule again from zero
*/

// HandleListGamePresets returns the game presets
func (m *Manager) HandleListGamePresets(w http.ResponseWriter, r *http.Request) {
	js, _ := json.Marshal(GamePresets)
	utils.SendJSONResponse(w, string(js))
}

// GameRuleCreated is one rule made by HandleAddGameProxy
type GameRuleCreated struct {
	UUID   string
	Name   string
	Listen string
	Target string
}

// splitTarget accepts "host" or "host:port" and returns the host and the port ("" when not given)
func splitTarget(s string) (host, port string) {
	s = strings.TrimSpace(s)
	if h, p, err := net.SplitHostPort(s); err == nil {
		return h, p
	}
	return strings.Trim(s, "[]"), ""
}

// BuildGameRules turns an "Add a game server" request into rule options without creating anything.
// listenHost is the address to open the ports on ("" = every address); target is the game server's host or host:port.
// For a preset with several ports the ports of the preset are used on both sides.
func (m *Manager) BuildGameRules(presetID, name, listenHost, target, listenPort, targetPort string) ([]ProxyRelayOptions, error) {
	preset, ok := FindGamePreset(presetID)
	if !ok {
		return nil, errString("unknown game")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = preset.Name
	}
	tHost, tPort := splitTarget(target)
	if tHost == "" {
		return nil, errString("enter the address of the game server")
	}
	if targetPort == "" {
		targetPort = tPort
	}
	if len(preset.Ports) > 1 && (listenPort != "" || targetPort != "") {
		return nil, errString("this game uses fixed ports; leave the port fields empty")
	}
	var out []ProxyRelayOptions
	group := ""
	if len(preset.Ports) > 1 {
		group = newGroupID()
	}
	for _, gp := range preset.Ports {
		lp, tp := strconv.Itoa(gp.Port), strconv.Itoa(gp.Port)
		if gp.Port == 0 || len(preset.Ports) == 1 {
			if listenPort != "" {
				lp = listenPort
			}
			if targetPort != "" {
				tp = targetPort
			} else if listenPort != "" && gp.Port == 0 {
				tp = listenPort
			}
		}
		if lp == "0" || tp == "0" || (gp.Port == 0 && listenPort == "") {
			return nil, errString("enter the port the game uses")
		}
		rn := name
		if len(preset.Ports) > 1 {
			rn = name + " (" + lp + ")"
		}
		timeout := preset.IdleSeconds
		if timeout <= 0 {
			timeout = m.Options.DefaultTimeout
		}
		out = append(out, ProxyRelayOptions{
			Name: rn, ListeningAddr: net.JoinHostPort(listenHost, lp), ProxyAddr: net.JoinHostPort(tHost, tp),
			Timeout: timeout, UseTCP: gp.TCP, UseUDP: gp.UDP, GameType: gameTypeOf(preset), GameGroup: group,
		})
	}
	return out, nil
}

func newGroupID() string { return uuid.New().String() }

// groupMembers returns the rules that belong to one game server (a preset with several ports); a plain rule is its own group of one
func (m *Manager) groupMembers(id string) []*ProxyRelayInstance {
	var out []*ProxyRelayInstance
	for _, c := range m.Configs {
		if c.UUID == id || (c.GameGroup != "" && c.GameGroup == id) {
			out = append(out, c)
		}
	}
	return out
}

func gameTypeOf(p GamePreset) string { return p.ID } // every rule made by the game flow knows its preset, generic ones too

type errString string

func (e errString) Error() string { return string(e) }

// HandleAddGameProxy creates the rules of a game preset
func (m *Manager) HandleAddGameProxy(w http.ResponseWriter, r *http.Request) {
	presetID, _ := utils.PostPara(r, "preset")
	name, _ := utils.PostPara(r, "name")
	target, _ := utils.PostPara(r, "target")
	listenHost, _ := utils.PostPara(r, "listenHost")
	listenPort, _ := utils.PostPara(r, "listenPort")
	targetPort, _ := utils.PostPara(r, "targetPort")
	proxyProto, _ := utils.PostInt(r, "proxyProtocolVersion")
	logging, _ := utils.PostBool(r, "enableLogging")
	mcPing, _ := utils.PostBool(r, "mcStatusPing")
	startNow, _ := utils.PostBool(r, "start")
	accessRuleUUID, _ := utils.PostPara(r, "accessRuleUUID")
	if timeoutStr, _ := utils.PostPara(r, "timeout"); timeoutStr != "" {
		if _, err := strconv.Atoi(timeoutStr); err != nil {
			utils.SendErrorResponse(w, "invalid timeout value: "+timeoutStr)
			return
		}
	}
	rules, err := m.BuildGameRules(presetID, name, strings.TrimSpace(listenHost), target, strings.TrimSpace(listenPort), strings.TrimSpace(targetPort))
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	// validate everything first so a failing second port leaves no half-made game behind
	for i := range rules {
		rules[i].Name = strings.TrimSpace(rules[i].Name)
		if timeoutStr, _ := utils.PostPara(r, "timeout"); timeoutStr != "" {
			rules[i].Timeout, _ = strconv.Atoi(timeoutStr)
		}
		rules[i].ProxyProtocolVersion = convertIntToProxyProtocolVersion(proxyProto)
		rules[i].EnableLogging = logging
		rules[i].AccessRuleUUID = accessRuleUUID
		rules[i].MCStatusPing = mcPing && rules[i].GameType == "minecraft-java" && rules[i].UseTCP
		if err := m.validateConfig("", rules[i].Name, rules[i].ListeningAddr, rules[i].ProxyAddr, rules[i].UseTCP, rules[i].UseUDP, false, false); err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
		if err := m.checkTarget(rules[i].ProxyAddr); err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
		for j := 0; j < i; j++ {
			if portOf(rules[j].ListeningAddr) == portOf(rules[i].ListeningAddr) && ((rules[j].UseTCP && rules[i].UseTCP) || (rules[j].UseUDP && rules[i].UseUDP)) {
				utils.SendErrorResponse(w, "the same port is used twice")
				return
			}
		}
	}
	created := []GameRuleCreated{}
	for i := range rules {
		id := m.NewConfig(&rules[i])
		created = append(created, GameRuleCreated{UUID: id, Name: rules[i].Name, Listen: rules[i].ListeningAddr, Target: rules[i].ProxyAddr})
		if startNow {
			if cfg, err := m.GetConfigByUUID(id); err == nil {
				cfg.Start()
			}
		}
	}
	js, _ := json.Marshal(created)
	utils.SendJSONResponse(w, string(js))
}

// HandleGetStats returns the statistics of one rule, or of all the rules of one game server with ?group=
func (m *Manager) HandleGetStats(w http.ResponseWriter, r *http.Request) {
	if group, _ := utils.GetPara(r, "group"); group != "" {
		members := m.groupMembers(group)
		if len(members) == 0 {
			utils.SendErrorResponse(w, "config not found")
			return
		}
		parts := make([]StatsSnapshot, 0, len(members))
		for _, c := range members {
			parts = append(parts, c.Stats())
		}
		js, _ := json.Marshal(MergeStats(parts))
		utils.SendJSONResponse(w, string(js))
		return
	}
	uuid, err := utils.GetPara(r, "uuid")
	if err != nil {
		utils.SendErrorResponse(w, "invalid uuid given")
		return
	}
	cfg, err := m.GetConfigByUUID(uuid)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	js, _ := json.Marshal(cfg.Stats())
	utils.SendJSONResponse(w, string(js))
}

// StatsBrief is the short form for the list
type StatsBrief struct {
	Current  int64
	Total    int64
	BytesIn  int64
	BytesOut int64
	TodayIn  int64 // bytes since midnight
	TodayOut int64
	Peak     int64   // most players at once today
	Backend  string  // "up", "down" or "unknown", as last checked (the list never connects by itself)
	Spark    []int64 // bytes per second, in plus out, last 5 minutes
}

// HandleStatsSummary returns a few numbers for every rule (nothing at all while the statistics switch is off)
func (m *Manager) HandleStatsSummary(w http.ResponseWriter, r *http.Request) {
	out := map[string]interface{}{"Enabled": m.statsEnabled()}
	rules := map[string]StatsBrief{}
	if m.statsEnabled() {
		for _, c := range m.Configs {
			s := c.getStats().snapshot()
			spark := make([]int64, len(s.RateInSeries))
			for i := range spark {
				spark[i] = s.RateInSeries[i]
				if i < len(s.RateOutSeries) {
					spark[i] += s.RateOutSeries[i]
				}
			}
			rules[c.UUID] = StatsBrief{Current: s.CurrentConnections, Total: s.TotalConnections, BytesIn: s.BytesIn, BytesOut: s.BytesOut,
				TodayIn: s.TodayBytesIn, TodayOut: s.TodayBytesOut, Peak: s.PeakConcurrent, Backend: c.backendCachedIfRunning(), Spark: spark}
		}
	}
	out["Rules"] = rules
	js, _ := json.Marshal(out)
	utils.SendJSONResponse(w, string(js))
}

// HandleResetStats starts the counters of a rule (or of every rule of a game server, with group=) again from zero
func (m *Manager) HandleResetStats(w http.ResponseWriter, r *http.Request) {
	if group, _ := utils.PostPara(r, "group"); group != "" {
		members := m.groupMembers(group)
		if len(members) == 0 {
			utils.SendErrorResponse(w, "config not found")
			return
		}
		for _, c := range members {
			c.ResetStats()
		}
		utils.SendOK(w)
		return
	}
	uuid, err := utils.PostPara(r, "uuid")
	if err != nil {
		utils.SendErrorResponse(w, "invalid uuid given")
		return
	}
	cfg, err := m.GetConfigByUUID(uuid)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	cfg.ResetStats()
	utils.SendOK(w)
}
