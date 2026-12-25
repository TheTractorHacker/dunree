package main

import (
	"path/filepath"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/baseline"
	"github.com/TheTractorHacker/dunree/mod/webuitls"
)

func TestWebUITLSSwitchAndPerInstallFile(t *testing.T) {
	oldConf, oldMode, oldSource := CONF_FOLDER, *webUITLSMode, webUITLSSource
	t.Cleanup(func() { CONF_FOLDER, *webUITLSMode, webUITLSSource = oldConf, oldMode, oldSource })
	CONF_FOLDER = t.TempDir()

	*webUITLSMode, webUITLSSource = webuitls.ModeAuto, webuitls.SourceFlag
	if switchWebUIHTTPS(webuitls.ModeOff) == nil {
		t.Fatal("the flag must win over the page")
	}
	*webUITLSMode, webUITLSSource = webuitls.ModeOff, webuitls.SourceDefault
	if switchWebUIHTTPS("custom") == nil || switchWebUIHTTPS(webuitls.ModeOff) == nil {
		t.Fatal("bad choices accepted")
	}
	if err := switchWebUIHTTPS(webuitls.ModeAuto); err != nil {
		t.Fatal(err)
	}
	if mode, found, err := webuitls.LoadSetting(CONF_FOLDER); err != nil || !found || mode != webuitls.ModeAuto {
		t.Fatal(mode, found, err)
	}
	//the certificate exists before the restart
	if _, err := webuitls.EnsureCert(filepath.Join(CONF_FOLDER, "webui"), webuitls.ModeCustom); err != nil {
		t.Fatal(err)
	}
	if !skipFullExport(webuitls.SettingFileName) || !isPerInstallFile(webuitls.SettingFileName) {
		t.Fatal("the HTTPS choice must not travel with a configuration backup")
	}
}

// a first start that stopped right after storing the HTTPS choice is still a new installation
func TestStoredHTTPSChoiceKeepsInstallFresh(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "conf")
	if err := webuitls.SaveSetting(conf, webuitls.ModeAuto); err != nil {
		t.Fatal(err)
	}
	if fresh, why := baseline.IsFresh(baseline.CaptureProbe(filepath.Join(dir, "sys.db"), conf)); !fresh {
		t.Fatal(why)
	}
}
