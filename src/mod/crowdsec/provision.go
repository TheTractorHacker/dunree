package crowdsec

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

/*
	Provisioning: the one place that turns "a CrowdSec server and a bouncer key exist for this Dunree" into saved
	settings. Three ways lead here, so the three ways of installing CrowdSec behave the same:

	  - the one-click setup in the admin page (setup.go) registers the key itself and calls Apply with force=true,
	  - tools/install/install-crowdsec.sh writes <conf>/crowdsec/provision.json (mode 0600) and Dunree applies it at its
	    next start (the file is removed once its content is sealed in the vault),
	  - the container bundle passes DUNREE_CROWDSEC_LAPI, DUNREE_CROWDSEC_KEY and DUNREE_CROWDSEC_MODE.

	The file and the variables only apply while CrowdSec was never configured on this install (a first start). Anything
	the administrator saved later (another mode, CrowdSec switched off, another server) is never overwritten by a
	leftover variable of the container or an old file.
*/

// ProvisionFile is the hand-off file written by the installer script, inside the vault folder
const ProvisionFile = "provision.json"

// Environment variables of the container bundle
const (
	EnvLAPI = "DUNREE_CROWDSEC_LAPI"
	EnvKey  = "DUNREE_CROWDSEC_KEY"
	EnvMode = "DUNREE_CROWDSEC_MODE"
)

// DefaultLAPI is where a CrowdSec installed from packages listens
const DefaultLAPI = "http://127.0.0.1:8080"

// Provision is a ready made connection to a CrowdSec Local API
type Provision struct {
	LAPIURL string `json:"lapiUrl"`
	Key     string `json:"key"`
	Mode    string `json:"mode"` // log (default) or enforce
}

// Validate checks the values and fills in the defaults (address and mode)
func (p *Provision) Validate() error {
	p.LAPIURL = strings.TrimSpace(p.LAPIURL)
	p.Key = strings.TrimSpace(p.Key)
	p.Mode = strings.ToLower(strings.TrimSpace(p.Mode))
	if p.LAPIURL == "" {
		p.LAPIURL = DefaultLAPI
	}
	if p.Mode == "" {
		p.Mode = ModeLog
	}
	if p.Mode != ModeLog && p.Mode != ModeEnforce {
		return fmt.Errorf("unknown mode %q (use log or enforce)", p.Mode)
	}
	if _, err := ParseLAPIURL(p.LAPIURL); err != nil {
		return err
	}
	return ValidKey(p.Key)
}

// ProvisionFromEnv reads the container variables. It returns nil when no key is set (nothing to do).
func ProvisionFromEnv(getenv func(string) string) (*Provision, error) {
	key := strings.TrimSpace(getenv(EnvKey))
	if key == "" {
		return nil, nil
	}
	p := &Provision{LAPIURL: getenv(EnvLAPI), Key: key, Mode: getenv(EnvMode)}
	if err := p.Validate(); err != nil {
		return nil, errors.New(strings.ReplaceAll(err.Error(), key, "[key]"))
	}
	return p, nil
}

// ReadProvisionFile reads the hand-off file of the installer script. It returns nil when there is none.
func ReadProvisionFile(dir string) (*Provision, error) {
	f, err := os.Open(filepath.Join(dir, ProvisionFile))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 8<<10))
	if err != nil {
		return nil, err
	}
	var p Provision
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, errors.New("the CrowdSec hand-off file is not valid")
	}
	if err := p.Validate(); err != nil {
		return nil, errors.New("the CrowdSec hand-off file is not valid: " + strings.ReplaceAll(err.Error(), p.Key, "[key]"))
	}
	return &p, nil
}

// RemoveProvisionFile deletes the hand-off file (its key is in the vault by then)
func RemoveProvisionFile(dir string) error {
	err := os.Remove(filepath.Join(dir, ProvisionFile))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Configured reports whether CrowdSec was ever configured on this install (settings saved, or a key stored)
func (m *Manager) Configured() bool {
	if m.KeySet() {
		return true
	}
	if m.kv == nil {
		return false
	}
	var s Settings
	return m.kv.Read(DBTable, DBKey, &s) == nil
}

// Apply saves the connection and switches CrowdSec on in the chosen mode. Settings that exist (policies, site rules,
// timings) are kept; only on/off, address, key and mode change. With force false nothing happens when CrowdSec was
// configured before: it returns applied=false.
func (m *Manager) Apply(p Provision, force bool) (applied bool, err error) {
	if err := p.Validate(); err != nil {
		return false, errors.New(strings.ReplaceAll(err.Error(), p.Key, "[key]"))
	}
	if !force && m.Configured() {
		return false, nil
	}
	s := m.Settings()
	s.Enabled, s.LAPIURL, s.Mode = true, p.LAPIURL, p.Mode
	if err := m.Set(SetInput{Settings: s, APIKey: p.Key}); err != nil {
		return false, errors.New(strings.ReplaceAll(err.Error(), p.Key, "[key]"))
	}
	return true, nil
}
