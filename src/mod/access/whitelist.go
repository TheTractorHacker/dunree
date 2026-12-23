package access

import (
	"strings"

	"github.com/TheTractorHacker/dunree/mod/netutils"
)

/*
	Whitelist.go

	This script handles whitelist related functions
*/

const (
	EntryType_CountryCode int = 0
	EntryType_IP          int = 1
)

type WhitelistEntry struct {
	EntryType int    //Entry type of whitelist, Country Code or IP
	CC        string //ISO Country Code
	IP        string //IP address or range
	Comment   string //Comment for this entry
}

//Geo Whitelist

func (s *AccessRule) AddCountryCodeToWhitelist(countryCode string, comment string) {
	s.editList(&s.WhiteListCountryCode, func(m map[string]string) { m[strings.ToLower(countryCode)] = comment })
}

func (s *AccessRule) RemoveCountryCodeFromWhitelist(countryCode string) {
	s.editList(&s.WhiteListCountryCode, func(m map[string]string) { delete(m, strings.ToLower(countryCode)) })
}

func (s *AccessRule) IsCountryCodeWhitelisted(countryCode string) bool {
	countryCode = strings.ToLower(countryCode)
	whitelistCC := s.list(&s.WhiteListCountryCode)
	_, ok := whitelistCC[countryCode]
	return ok
}

func (s *AccessRule) GetAllWhitelistedCountryCode() []*WhitelistEntry {
	whitelistedCountryCode := []*WhitelistEntry{}
	whitelistCC := s.list(&s.WhiteListCountryCode)
	for cc, comment := range whitelistCC {
		whitelistedCountryCode = append(whitelistedCountryCode, &WhitelistEntry{
			EntryType: EntryType_CountryCode,
			CC:        cc,
			Comment:   comment,
		})
	}
	return whitelistedCountryCode
}

//IP Whitelist

func (s *AccessRule) AddIPToWhiteList(ipAddr string, comment string) {
	s.editList(&s.WhiteListIP, func(m map[string]string) { m[ipAddr] = comment })
}

func (s *AccessRule) RemoveIPFromWhiteList(ipAddr string) {
	s.editList(&s.WhiteListIP, func(m map[string]string) { delete(m, ipAddr) })
}

func (s *AccessRule) IsIPWhitelisted(ipAddr string) bool {
	//Check for IP wildcard and CIRD rules
	WhitelistedIP := s.list(&s.WhiteListIP)
	for ipOrCIDR, _ := range WhitelistedIP {
		// {{name}} entries stand for the current value of a variable (see vars.go)
		if name, ok := EntryVar(ipOrCIDR); ok {
			if matchVarEntry(ipAddr, name) {
				return true
			}
			continue
		}
		wildcardMatch := netutils.MatchIpWildcard(ipAddr, ipOrCIDR)
		if wildcardMatch {
			return true
		}

		cidrMatch := netutils.MatchIpCIDR(ipAddr, ipOrCIDR)
		if cidrMatch {
			return true
		}
	}

	//Check for loopback match
	if s.on(&s.WhitelistAllowLocalAndLoopback) {
		if s.parent.IsLoopbackRequest(ipAddr) || s.parent.IsPrivateIPRange(ipAddr) {
			return true
		}
	}

	return false
}

func (s *AccessRule) GetAllWhitelistedIp() []*WhitelistEntry {
	whitelistedIp := []*WhitelistEntry{}
	currentWhitelistedIP := s.list(&s.WhiteListIP)
	for ipOrCIDR, comment := range currentWhitelistedIP {
		thisEntry := WhitelistEntry{
			EntryType: EntryType_IP,
			IP:        ipOrCIDR,
			Comment:   comment,
		}
		whitelistedIp = append(whitelistedIp, &thisEntry)
	}

	return whitelistedIp
}
