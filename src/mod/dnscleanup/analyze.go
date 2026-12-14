package dnscleanup

import (
	"net/netip"
	"sort"
	"strings"
)

// Flag codes. The page turns each code into a sentence (the server never sends prose, so the page can translate it).
const (
	FlagInUse        = "in-use"         // danger: the name is served by a Dunree site (Arg: the site)
	FlagPointsHere   = "points-here"    // warn: the address is one of this server's addresses (Arg: the address)
	FlagMail         = "mail"           // warn: MX / SPF / DMARC / DKIM record, removing it can stop mail
	FlagDuplicate    = "duplicate"      // warn: the same type, name and content exists more than once
	FlagDanglingName = "dangling-cname" // warn: CNAME to a name of the same zone that has no record (Arg: the target)
	FlagACME         = "acme-challenge" // info: left over from a certificate request
	FlagNoSite       = "no-site"        // info: Dunree has no site with this name (it may be used by something else)
	FlagNoDelete     = "protected"      // warn: NS / SOA records of the zone; the provider usually refuses to delete them
)

// Flag is one hint about a record
type Flag struct {
	Code  string `json:"code"`
	Level string `json:"level"` // danger, warn, info
	Arg   string `json:"arg,omitempty"`
}

// Analysis is the offline hints for one zone
type Analysis struct {
	Flags   map[string][]Flag `json:"flags"`   // record id -> flags
	Missing []string          `json:"missing"` // Dunree sites in this zone that have no record at all
}

func canon(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }

func inZone(name, zone string) bool { return name == zone || strings.HasSuffix(name, "."+zone) }

// hostMatches reports whether the record name rec and the Dunree host h refer to names that can overlap:
// equal, or one of them is a wildcard that covers the other
func hostMatches(rec, h string) bool {
	if rec == h {
		return true
	}
	if strings.HasPrefix(h, "*.") && strings.HasSuffix(rec, h[1:]) { // wildcard site, concrete or wildcard record below it
		return true
	}
	if strings.HasPrefix(rec, "*.") && strings.HasSuffix(h, rec[1:]) { // wildcard record answering a concrete site
		return true
	}
	return false
}

func isAddrType(t string) bool { return t == "A" || t == "AAAA" || t == "CNAME" }

// Analyze computes the hints. hosts are the host names (and aliases) of the Dunree proxy rules; localIPs are the
// addresses of this server (interfaces and the floating address), as strings. Nothing here touches the network.
func Analyze(zone string, recs []Record, hosts []string, localIPs []string) Analysis {
	zone = canon(zone)
	out := Analysis{Flags: map[string][]Flag{}}
	hs := make([]string, 0, len(hosts))
	seenH := map[string]bool{}
	for _, h := range hosts {
		h = canon(h)
		if h == "" || seenH[h] || strings.ContainsAny(h, " /") {
			continue
		}
		seenH[h] = true
		hs = append(hs, h)
	}
	sort.Strings(hs)
	local := map[netip.Addr]bool{}
	for _, s := range localIPs {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			local[a.Unmap()] = true
		}
	}
	names := map[string]bool{} // every record name, to find CNAME targets that do not exist
	for _, r := range recs {
		names[canon(r.Name)] = true
	}
	type key struct{ t, n, c string }
	groups := map[key][]string{}
	for _, r := range recs {
		groups[key{r.Type, canon(r.Name), strings.ToLower(strings.TrimSpace(r.Content))}] = append(groups[key{r.Type, canon(r.Name), strings.ToLower(strings.TrimSpace(r.Content))}], r.ID)
	}
	for k := range groups {
		sort.Strings(groups[k])
	}
	add := func(id string, f Flag) { out.Flags[id] = append(out.Flags[id], f) }

	covered := map[string]bool{} // Dunree hosts that have an address record in this zone
	for _, r := range recs {
		name := canon(r.Name)
		t := strings.ToUpper(r.Type)
		if isAddrType(t) {
			site := ""
			for _, h := range hs {
				if hostMatches(name, h) {
					if site == "" || h == name {
						site = h
					}
				}
				if name == h || (strings.HasPrefix(name, "*.") && !strings.HasPrefix(h, "*.") && strings.HasSuffix(h, name[1:])) {
					covered[h] = true // the site has its own record, or a wildcard record answers it
				}
			}
			if site != "" {
				add(r.ID, Flag{FlagInUse, "danger", site})
			} else {
				add(r.ID, Flag{FlagNoSite, "info", ""})
			}
		}
		if t == "A" || t == "AAAA" {
			if a, err := netip.ParseAddr(strings.TrimSpace(r.Content)); err == nil && local[a.Unmap()] {
				add(r.ID, Flag{FlagPointsHere, "warn", a.String()})
			}
		}
		if t == "MX" || (t == "TXT" && isMailTXT(name, r.Content)) {
			add(r.ID, Flag{FlagMail, "warn", ""})
		}
		if t == "TXT" && (strings.HasPrefix(name, "_acme-challenge.") || name == "_acme-challenge") {
			add(r.ID, Flag{FlagACME, "info", ""})
		}
		if t == "CNAME" {
			tgt := canon(r.Content)
			if tgt != "" && inZone(tgt, zone) && !names[tgt] && !wildcardCovers(names, tgt, zone) {
				add(r.ID, Flag{FlagDanglingName, "warn", tgt})
			}
		}
		if (t == "NS" || t == "SOA") && name == zone {
			add(r.ID, Flag{FlagNoDelete, "warn", ""})
		}
		if ids := groups[key{r.Type, name, strings.ToLower(strings.TrimSpace(r.Content))}]; len(ids) > 1 && ids[0] != r.ID {
			add(r.ID, Flag{FlagDuplicate, "warn", ""})
		}
	}
	for _, h := range hs {
		if !inZone(strings.TrimPrefix(h, "*."), zone) || covered[h] {
			continue
		}
		out.Missing = append(out.Missing, h)
	}
	return out
}

// wildcardCovers: a wildcard record of the zone answers the name
func wildcardCovers(names map[string]bool, name, zone string) bool {
	for n := range names {
		if strings.HasPrefix(n, "*.") && strings.HasSuffix(name, n[1:]) {
			return true
		}
	}
	return false
}

func isMailTXT(name, content string) bool {
	c := strings.ToLower(strings.TrimSpace(strings.Trim(content, "\"")))
	return strings.HasPrefix(c, "v=spf1") || strings.HasPrefix(c, "v=dmarc1") || strings.HasPrefix(c, "v=dkim1") ||
		strings.HasPrefix(name, "_dmarc.") || strings.Contains(name, "._domainkey.")
}

// HasDanger reports whether one of the flags is a danger
func HasDanger(flags []Flag) bool {
	for _, f := range flags {
		if f.Level == "danger" {
			return true
		}
	}
	return false
}
