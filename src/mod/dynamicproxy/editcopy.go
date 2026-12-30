// Copyright (c) 2026 Foley IT. Part of Dunree, licensed under AGPL-3.0. This file is new in Dunree.

package dynamicproxy

import "slices"

// EditCopy is a copy of a proxy rule that an admin change can work on while requests keep reading the
// published one. Running state (proxies, detectors) is shared; the lists and settings blocks that edits
// write into are copied. Publish it with UpdateToRuntime. The default site is returned as it is, it is
// replaced as a whole.
func (ep *ProxyEndpoint) EditCopy() *ProxyEndpoint {
	if ep == nil || ep.ProxyType == ProxyTypeRoot {
		return ep
	}
	//Field by field: the struct holds an atomic that requests write (a test checks that no field is missed)
	cp := &ProxyEndpoint{}
	cp.ProxyType = ep.ProxyType
	cp.RootOrMatchingDomain = ep.RootOrMatchingDomain
	cp.MatchingDomainAlias = ep.MatchingDomainAlias
	cp.ActiveOrigins = ep.ActiveOrigins
	cp.InactiveOrigins = ep.InactiveOrigins
	cp.UseStickySession = ep.UseStickySession
	cp.UseActiveLoadBalance = ep.UseActiveLoadBalance
	cp.LoadBalanceConfig = ep.LoadBalanceConfig
	cp.Disabled = ep.Disabled
	cp.ListeningPorts = ep.ListeningPorts
	cp.BypassGlobalTLS = ep.BypassGlobalTLS
	cp.EnableConnectSupport = ep.EnableConnectSupport
	cp.TlsOptions = ep.TlsOptions
	cp.VirtualDirectories = ep.VirtualDirectories
	cp.EnableUpgradeForwarding = ep.EnableUpgradeForwarding
	cp.DisableWebSocket = ep.DisableWebSocket
	cp.WebsocketTimeout = ep.WebsocketTimeout
	cp.EnableTimeoutRefreshOnActivity = ep.EnableTimeoutRefreshOnActivity
	cp.HeaderRewriteRules = ep.HeaderRewriteRules
	cp.EnableWebsocketCustomHeaders = ep.EnableWebsocketCustomHeaders
	cp.AuthenticationProvider = ep.AuthenticationProvider
	cp.RequireRateLimit = ep.RequireRateLimit
	cp.RateLimit = ep.RateLimit
	cp.RateLimitBurst = ep.RateLimitBurst
	cp.RateLimitLocal = ep.RateLimitLocal
	cp.RateLimitDryRun = ep.RateLimitDryRun
	cp.RateLimitMode = ep.RateLimitMode
	cp.RateLimitTrustPaths = ep.RateLimitTrustPaths
	cp.RateLimitExempt = ep.RateLimitExempt
	cp.RequireCaptcha = ep.RequireCaptcha
	cp.CaptchaConfig = ep.CaptchaConfig
	cp.DisableUptimeMonitor = ep.DisableUptimeMonitor
	cp.UptimeHealthyStatus = ep.UptimeHealthyStatus
	cp.UptimeMonitorURI = ep.UptimeMonitorURI
	cp.DisableAutoFallback = ep.DisableAutoFallback
	cp.DisableLogging = ep.DisableLogging
	cp.DisableStatisticCollection = ep.DisableStatisticCollection
	cp.BlockCommonExploits = ep.BlockCommonExploits
	cp.BlockAICrawlers = ep.BlockAICrawlers
	cp.MitigationAction = ep.MitigationAction
	cp.WAF = ep.WAF
	cp.WAFSource = ep.WAFSource
	cp.WAFProfile = ep.WAFProfile
	cp.WAFExtra = ep.WAFExtra
	cp.DisableChunkedTransferEncoding = ep.DisableChunkedTransferEncoding
	cp.ForceHTTP11 = ep.ForceHTTP11
	cp.MaxRequestBodyBytes = ep.MaxRequestBodyBytes
	cp.RequestTimeout = ep.RequestTimeout
	cp.UpstreamDialTimeout = ep.UpstreamDialTimeout
	cp.SanitiseClientIPHeaders = ep.SanitiseClientIPHeaders
	cp.AppHasOwnSignIn = ep.AppHasOwnSignIn
	cp.AccessFilterUUID = ep.AccessFilterUUID
	cp.ClientCert = ep.ClientCert
	cp.PathRules = ep.PathRules
	cp.AllowedPeerCIDRs = ep.AllowedPeerCIDRs
	cp.BotPolicy = ep.BotPolicy
	cp.BotAllowUA = ep.BotAllowUA
	cp.HeaderRules = ep.HeaderRules
	cp.HeaderRulesMode = ep.HeaderRulesMode
	cp.HeaderRulesExcept = ep.HeaderRulesExcept
	cp.SecondaryPortsTLS = ep.SecondaryPortsTLS
	cp.DefaultSiteOption = ep.DefaultSiteOption
	cp.DefaultSiteValue = ep.DefaultSiteValue
	cp.parent = ep.parent
	cp.detector = ep.detector
	cp.clientCert = ep.clientCert
	cp.clientCertErr = ep.clientCertErr
	cp.pathRules = ep.pathRules
	cp.pathRulesErr = ep.pathRulesErr
	cp.peerSet = ep.peerSet
	cp.peerSetErr = ep.peerSetErr
	cp.headerRules = ep.headerRules
	cp.headerRulesErr = ep.headerRulesErr
	cp.headerRulesAny = ep.headerRulesAny
	cp.headerExcept = ep.headerExcept
	cp.basicScope = ep.basicScope
	cp.basicScopeErr = ep.basicScopeErr
	cp.Tags = ep.Tags
	cp.Ops = ep.Ops
	cp.Script = ep.Script
	cp.Sablier = ep.Sablier
	cp.WAFAPI = ep.WAFAPI
	cp.wafRT.Store(ep.wafRT.Load())

	cp.ActiveOrigins = slices.Clone(ep.ActiveOrigins)
	cp.InactiveOrigins = slices.Clone(ep.InactiveOrigins)
	cp.MatchingDomainAlias = slices.Clone(ep.MatchingDomainAlias)
	cp.Tags = slices.Clone(ep.Tags)
	cp.VirtualDirectories = slices.Clone(ep.VirtualDirectories)
	for i, vd := range cp.VirtualDirectories {
		if vd != nil {
			moved := *vd
			moved.parent = cp //folder requests read header and login settings from their rule
			cp.VirtualDirectories[i] = &moved
		}
	}
	if ep.HeaderRewriteRules != nil {
		rules := *ep.HeaderRewriteRules
		rules.UserDefinedHeaders = slices.Clone(rules.UserDefinedHeaders)
		cp.HeaderRewriteRules = &rules
	}
	if ep.CaptchaConfig != nil {
		captchaCfg := *ep.CaptchaConfig
		captchaCfg.ExceptionRules = slices.Clone(captchaCfg.ExceptionRules)
		cp.CaptchaConfig = &captchaCfg
	}
	if ep.AuthenticationProvider != nil {
		auth := *ep.AuthenticationProvider
		cp.AuthenticationProvider = &auth
	}
	return cp
}
