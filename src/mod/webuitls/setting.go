// Copyright (c) 2026 Foley IT. Part of Dunree, licensed under AGPL-3.0. This file is new in Dunree.

package webuitls

/*
	setting.go

	Which HTTPS mode the admin interface runs in when -webui_tls is not given.

	  1. an explicit -webui_tls flag always wins and nothing is stored;
	  2. else the stored choice, <conf>/webui_tls.json;
	  3. else a NEW installation gets "auto", and that is stored so the next start is the same;
	  4. else (an existing installation) "off", as before this setting existed.

	The file belongs to this server only: it is left out of the configuration export, kept by an import,
	and not part of cluster sync or the configuration history.
*/

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// SettingFileName is the stored choice, relative to the config folder
const SettingFileName = "webui_tls.json"

// Where the mode in effect comes from
const (
	SourceFlag    = "flag"    //-webui_tls on the command line or in the service file
	SourceSetting = "setting" //the stored choice
	SourceDefault = "default" //neither: an existing installation
)

type setting struct {
	Mode string `json:"mode"` //ModeAuto or ModeOff
}

// LoadSetting returns the stored choice. found is false when there is none; an unreadable file is an error.
func LoadSetting(confDir string) (mode string, found bool, err error) {
	b, err := os.ReadFile(filepath.Join(confDir, SettingFileName))
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", true, err
	}
	var s setting
	if err := json.Unmarshal(b, &s); err != nil {
		return "", true, err
	}
	if s.Mode != ModeAuto && s.Mode != ModeOff {
		return "", true, errors.New("the mode must be auto or off")
	}
	return s.Mode, true, nil
}

// SaveSetting stores the choice
func SaveSetting(confDir, mode string) error {
	if mode != ModeAuto && mode != ModeOff {
		return errors.New("the mode must be auto or off")
	}
	if err := os.MkdirAll(confDir, 0700); err != nil {
		return err
	}
	b, _ := json.Marshal(setting{Mode: mode})
	return writeAtomic(filepath.Join(confDir, SettingFileName), append(b, '\n'), 0600)
}

// Resolve returns the mode to run in and where it comes from. freshInstall is true only when this start
// found nothing of an earlier installation. A damaged stored choice means HTTPS (plain HTTP is redirected,
// so the page stays reachable), and err says what is wrong.
func Resolve(confDir string, flagSet bool, flagValue string, freshInstall bool) (mode, source string, err error) {
	if flagSet {
		return flagValue, SourceFlag, nil
	}
	mode, found, err := LoadSetting(confDir)
	switch {
	case err != nil:
		return ModeAuto, SourceSetting, err
	case found:
		return mode, SourceSetting, nil
	case freshInstall:
		if err := SaveSetting(confDir, ModeAuto); err != nil {
			//not stored: the next start would differ, so do not begin with something that cannot last
			return ModeOff, SourceDefault, err
		}
		return ModeAuto, SourceSetting, nil
	}
	return ModeOff, SourceDefault, nil
}
