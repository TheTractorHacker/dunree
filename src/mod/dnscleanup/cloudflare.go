package dnscleanup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

/*
	Cloudflare implementation (https://developers.cloudflare.com/api/). Documented behaviour used:
	  GET    /zones?page=N&per_page=50                 zones the token may see, result_info.total_pages
	  GET    /zones/{zone}/dns_records?page=N&per_page=100
	  DELETE /zones/{zone}/dns_records/{record}
	  POST   /zones/{zone}/dns_records                 body: type, name, content (or data), ttl, proxied, priority, comment, tags
	Every answer is {"success":bool,"errors":[{"code":n,"message":"..."}],"result":...}. HTTP 429 carries Retry-After.
	Authentication: "Authorization: Bearer <API token>" (needs Zone:Zone:Read and Zone:DNS:Edit) or, for the older
	global key, X-Auth-Email and X-Auth-Key. Not verified against the real service from this build (no account here):
	the tests run against a fake that follows the documentation.
*/

// CloudflareAPIBase is the documented API base of Cloudflare. It is the only provider address in this package;
// an ACME profile may override it with its BaseURL field (also used by Cloudflare compatible services).
const CloudflareAPIBase = "https://api.cloudflare.com/client/v4"

const (
	cfMaxBody    = 8 << 20
	cfMaxPages   = 200
	cfMaxRetries = 3
)

var cfIDRe = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// CloudflareCreds are what the provider needs to sign requests
type CloudflareCreds struct {
	Token   string // API token
	Email   string // legacy: account email with Key
	Key     string // legacy: global API key
	BaseURL string // empty: CloudflareAPIBase
}

type cloudflare struct {
	base  string
	c     CloudflareCreds
	cl    *http.Client
	sleep func(ctx context.Context, d time.Duration)
}

// NewCloudflare checks the credentials for shape and returns the provider (no request is made)
func NewCloudflare(c CloudflareCreds, opt Options) (Provider, error) {
	c.Token, c.Email, c.Key = strings.TrimSpace(c.Token), strings.TrimSpace(c.Email), strings.TrimSpace(c.Key)
	if c.Token == "" && (c.Email == "" || c.Key == "") {
		return nil, errors.New("no Cloudflare API token is stored; add one (it needs Zone:Zone:Read and Zone:DNS:Edit)")
	}
	for _, s := range []string{c.Token, c.Email, c.Key} {
		if strings.ContainsAny(s, "\r\n\x00") {
			return nil, errors.New("the Cloudflare credentials contain characters that are not allowed")
		}
	}
	base := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if base == "" {
		base = CloudflareAPIBase
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the Cloudflare API address is not valid")
	}
	if u.Scheme != "https" {
		// plain http only for a service on this machine (tests, a local gateway); the token would travel in the clear
		host := u.Hostname()
		ip := net.ParseIP(host)
		if u.Scheme != "http" || (host != "localhost" && (ip == nil || !ip.IsLoopback())) {
			return nil, errors.New("the Cloudflare API address must start with https://")
		}
	}
	cl := opt.Client
	if cl == nil {
		cl = &http.Client{Timeout: 20 * time.Second}
	}
	// never follow a redirect: it could carry the token somewhere else
	cc := *cl
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	sl := opt.Sleep
	if sl == nil {
		sl = func(ctx context.Context, d time.Duration) {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
			case <-t.C:
			}
		}
	}
	return &cloudflare{base: base, c: c, cl: &cc, sleep: sl}, nil
}

func (p *cloudflare) Name() string { return "cloudflare" }

func (p *cloudflare) ValidID(id string) bool { return cfIDRe.MatchString(id) }

type cfEnvelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo struct {
		Page       int `json:"page"`
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

// do sends one request and returns the decoded envelope. 429 is retried up to cfMaxRetries times (Retry-After, at most 10 s).
func (p *cloudflare) do(ctx context.Context, method, path string, body any) (*cfEnvelope, int, error) {
	var payload []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		payload = b
	}
	for attempt := 0; ; attempt++ {
		var rd io.Reader
		if payload != nil {
			rd = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, p.base+path, rd)
		if err != nil {
			return nil, 0, err
		}
		if p.c.Token != "" {
			req.Header.Set("Authorization", "Bearer "+p.c.Token)
		} else {
			req.Header.Set("X-Auth-Email", p.c.Email)
			req.Header.Set("X-Auth-Key", p.c.Key)
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "dunree-dnscleanup/1")
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := p.cl.Do(req)
		if err != nil {
			// the error text of net/http holds the URL only, never a header; still shorten it
			return nil, 0, fmt.Errorf("could not reach the DNS provider: %s", shorten(cleanErr(err), 200))
		}
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, cfMaxBody+1))
		resp.Body.Close()
		if rerr != nil {
			return nil, resp.StatusCode, fmt.Errorf("the answer of the DNS provider was cut off: %s", shorten(rerr.Error(), 100))
		}
		if len(raw) > cfMaxBody {
			return nil, resp.StatusCode, errors.New("the answer of the DNS provider is too large")
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			if attempt >= cfMaxRetries {
				return nil, resp.StatusCode, ErrRateLimited
			}
			wait := time.Duration(attempt+1) * time.Second
			if s, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && s >= 0 {
				wait = time.Duration(s) * time.Second
			}
			if wait > 10*time.Second {
				wait = 10 * time.Second
			}
			p.sleep(ctx, wait)
			if ctx.Err() != nil {
				return nil, resp.StatusCode, ctx.Err()
			}
			continue
		}
		var env cfEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			if resp.StatusCode >= 300 {
				return nil, resp.StatusCode, &APIError{Status: resp.StatusCode}
			}
			return nil, resp.StatusCode, errors.New("the DNS provider sent an answer that is not understood")
		}
		if resp.StatusCode >= 300 || !env.Success {
			e := &APIError{Status: resp.StatusCode}
			if len(env.Errors) > 0 {
				e.Code, e.Message = env.Errors[0].Code, shorten(env.Errors[0].Message, 300)
			}
			return &env, resp.StatusCode, e
		}
		return &env, resp.StatusCode, nil
	}
}

func cleanErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err.Error() // without the URL
	}
	return err.Error()
}

func shorten(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func (p *cloudflare) ListZones(ctx context.Context) ([]Zone, error) {
	var out []Zone
	for page := 1; page <= cfMaxPages; page++ {
		env, _, err := p.do(ctx, http.MethodGet, "/zones?per_page=50&page="+strconv.Itoa(page), nil)
		if err != nil {
			return nil, err
		}
		var zs []struct {
			ID     string `json:"id"`
			Name   string `json:"name"`
			Status string `json:"status"`
		}
		if err := json.Unmarshal(env.Result, &zs); err != nil {
			return nil, errors.New("the zone list of the DNS provider is not understood")
		}
		for _, z := range zs {
			if p.ValidID(z.ID) {
				out = append(out, Zone{ID: z.ID, Name: strings.ToLower(z.Name), Status: z.Status})
			}
		}
		if len(zs) == 0 || page >= env.ResultInfo.TotalPages {
			return out, nil
		}
	}
	return out, errors.New("the account has more zones than this page can list")
}

type cfRecord struct {
	ID         string          `json:"id"`
	Type       string          `json:"type"`
	Name       string          `json:"name"`
	Content    string          `json:"content"`
	TTL        int             `json:"ttl"`
	Proxied    *bool           `json:"proxied"`
	Priority   *int            `json:"priority"`
	Comment    *string         `json:"comment"`
	Tags       []string        `json:"tags"`
	Data       json.RawMessage `json:"data"`
	CreatedOn  string          `json:"created_on"`
	ModifiedOn string          `json:"modified_on"`
}

func (c cfRecord) record() Record {
	r := Record{ID: c.ID, Type: strings.ToUpper(c.Type), Name: strings.ToLower(strings.TrimSuffix(c.Name, ".")), Content: c.Content,
		TTL: c.TTL, Proxied: c.Proxied, Priority: c.Priority, Tags: c.Tags, Created: c.CreatedOn, Modified: c.ModifiedOn}
	if c.Comment != nil {
		r.Comment = *c.Comment
	}
	if len(c.Data) > 0 && string(c.Data) != "null" {
		r.Data = c.Data
	}
	return r
}

func (p *cloudflare) ListRecords(ctx context.Context, zoneID string) ([]Record, error) {
	if !p.ValidID(zoneID) {
		return nil, errors.New("not a valid zone id")
	}
	var out []Record
	for page := 1; page <= cfMaxPages; page++ {
		env, _, err := p.do(ctx, http.MethodGet, "/zones/"+zoneID+"/dns_records?per_page=100&page="+strconv.Itoa(page), nil)
		if err != nil {
			return nil, err
		}
		var rs []cfRecord
		if err := json.Unmarshal(env.Result, &rs); err != nil {
			return nil, errors.New("the record list of the DNS provider is not understood")
		}
		for _, r := range rs {
			if p.ValidID(r.ID) {
				out = append(out, r.record())
			}
		}
		if len(rs) == 0 || page >= env.ResultInfo.TotalPages {
			return out, nil
		}
	}
	return out, errors.New("the zone has more records than this page can list")
}

func (p *cloudflare) DeleteRecord(ctx context.Context, zoneID, recordID string) error {
	if !p.ValidID(zoneID) || !p.ValidID(recordID) {
		return errors.New("not a valid id")
	}
	_, status, err := p.do(ctx, http.MethodDelete, "/zones/"+zoneID+"/dns_records/"+recordID, nil)
	if err != nil {
		if status == http.StatusNotFound {
			return ErrNotFound
		}
		return err
	}
	return nil
}

func (p *cloudflare) CreateRecord(ctx context.Context, zoneID string, r Record) (Record, error) {
	if !p.ValidID(zoneID) {
		return Record{}, errors.New("not a valid zone id")
	}
	body := map[string]any{"type": r.Type, "name": r.Name, "ttl": r.TTL}
	if len(r.Data) > 0 {
		body["data"] = r.Data
	} else {
		body["content"] = r.Content
	}
	if r.Proxied != nil {
		body["proxied"] = *r.Proxied
	}
	if r.Priority != nil {
		body["priority"] = *r.Priority
	}
	if r.Comment != "" {
		body["comment"] = r.Comment
	}
	if len(r.Tags) > 0 {
		body["tags"] = r.Tags
	}
	env, _, err := p.do(ctx, http.MethodPost, "/zones/"+zoneID+"/dns_records", body)
	if err != nil {
		return Record{}, err
	}
	var c cfRecord
	if err := json.Unmarshal(env.Result, &c); err != nil {
		return Record{}, errors.New("the provider created the record but its answer is not understood")
	}
	return c.record(), nil
}
