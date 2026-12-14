package dnscleanup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

/*
	Package dnscleanup lets the administrator remove DNS records they no longer need at a DNS provider, with a way
	back: a record that is "moved to the trash" is first copied (complete, as the provider returned it) into a local
	archive in the system database and only then deleted at the provider; "Restore" creates it again from that copy.

	Parts:
	  provider.go    the Provider interface and the shared types (Zone, Record)
	  cloudflare.go  the Cloudflare implementation (the only provider that is implemented; others are listed as not
	                 supported yet and never faked)
	  vault.go       the sealed storage of an own API token (AES-256-GCM, like the CrowdSec and AI assistant keys)
	  analyze.go     the offline hints about a record list (in use by a Dunree site, duplicate, dangling CNAME ...)
	  trash.go       the local archive, retention, export
	  service.go     plan (dry run), apply, restore, purge, settings; the only place that talks to a provider

	Outbound traffic: only to the API of the provider the administrator configured (Cloudflare: its documented API base,
	a constant of cloudflare.go that can be overridden by the BaseURL credential field of the ACME profile).
	The record content is never taken from the browser: the browser sends record ids, the server fetches the records
	itself and archives what the provider returned.
*/

// Record is one DNS record, with every field needed to create it again
type Record struct {
	ID       string          `json:"id"`
	Type     string          `json:"type"`
	Name     string          `json:"name"`
	Content  string          `json:"content"`
	TTL      int             `json:"ttl"`
	Proxied  *bool           `json:"proxied,omitempty"`
	Priority *int            `json:"priority,omitempty"`
	Comment  string          `json:"comment,omitempty"`
	Tags     []string        `json:"tags,omitempty"`
	Data     json.RawMessage `json:"data,omitempty"` // structured records (SRV, CAA, TLSA ...): the provider's own object
	Created  string          `json:"created,omitempty"`
	Modified string          `json:"modified,omitempty"`
}

// Zone is one DNS zone (domain) of the provider account
type Zone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status,omitempty"`
}

// Provider is what the cleanup needs from a DNS provider. Implementations must not follow redirects, must bound
// answer sizes and must retry rate limit answers only a few times.
type Provider interface {
	// Name is the provider key ("cloudflare")
	Name() string
	// ValidID reports whether id has the shape of a zone or record id of this provider (checked before an id is put into a URL)
	ValidID(id string) bool
	ListZones(ctx context.Context) ([]Zone, error)
	ListRecords(ctx context.Context, zoneID string) ([]Record, error)
	DeleteRecord(ctx context.Context, zoneID, recordID string) error
	CreateRecord(ctx context.Context, zoneID string, r Record) (Record, error)
}

// ErrNotFound is returned by DeleteRecord when the provider says the record does not exist (already gone)
var ErrNotFound = errors.New("the record does not exist (any more) at the provider")

// ErrRateLimited is returned after the retries for a rate limit answer ran out
var ErrRateLimited = errors.New("the provider is rate limiting this account; wait a minute and try again")

// APIError is an error answer of the provider, cleaned of anything that could carry a secret
type APIError struct {
	Status  int
	Code    int
	Message string
}

func (e *APIError) Error() string {
	m := e.Message
	if m == "" {
		m = "the provider refused the request"
	}
	switch e.Status {
	case 401, 403:
		return fmt.Sprintf("%s (HTTP %d): the token is wrong, expired or has too few rights; it needs Zone:Zone:Read and Zone:DNS:Edit", m, e.Status)
	}
	if e.Status > 0 {
		return fmt.Sprintf("%s (HTTP %d)", m, e.Status)
	}
	return m
}

// SupportedProviders lists the provider keys that have an implementation. Everything else is shown as "not supported yet".
func SupportedProviders() []string { return []string{"cloudflare"} }

// IsSupported reports whether a provider key (as in the ACME DNS profiles) can be cleaned up
func IsSupported(provider string) bool {
	provider = strings.ToLower(strings.TrimSpace(provider))
	for _, p := range SupportedProviders() {
		if p == provider {
			return true
		}
	}
	return false
}

// ProviderFromACME builds the provider for an ACME DNS profile (provider key and its credentials JSON, as stored by
// mod/acme). The credentials are only read here and never returned.
func ProviderFromACME(provider, credentialsJSON string, opt Options) (Provider, error) {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "cloudflare":
		var m map[string]any
		if err := json.Unmarshal([]byte(credentialsJSON), &m); err != nil {
			return nil, errors.New("the stored credentials of this ACME profile cannot be read")
		}
		str := func(k string) string {
			if v, ok := m[k].(string); ok {
				return strings.TrimSpace(v)
			}
			return ""
		}
		c := CloudflareCreds{Token: str("AuthToken"), Email: str("AuthEmail"), Key: str("AuthKey"), BaseURL: str("BaseURL")}
		// ZoneToken is the lego field for a token that may only read zones; use it when the DNS token is absent
		if c.Token == "" {
			c.Token = str("ZoneToken")
		}
		return NewCloudflare(c, opt)
	}
	return nil, errors.New("this DNS provider is not supported by DNS cleanup yet")
}

// Options are the knobs tests turn; zero values are the production defaults
type Options struct {
	Client *http.Client                               // nil: a client with a 20 s timeout that never follows redirects
	Sleep  func(ctx context.Context, d time.Duration) // pause before a retry (tests make it instant)
}
