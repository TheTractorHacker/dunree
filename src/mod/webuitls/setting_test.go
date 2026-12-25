package webuitls

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolve(t *testing.T) {
	check := func(dir string, flagSet bool, flagValue string, fresh bool, mode, source string) {
		t.Helper()
		m, s, _ := Resolve(dir, flagSet, flagValue, fresh)
		if m != mode || s != source {
			t.Fatalf("Resolve(set=%v %q fresh=%v) = %s/%s, want %s/%s", flagSet, flagValue, fresh, m, s, mode, source)
		}
	}
	//existing installation: nothing changes and nothing is written
	old := t.TempDir()
	check(old, false, ModeOff, false, ModeOff, SourceDefault)
	if _, err := os.Stat(filepath.Join(old, SettingFileName)); err == nil {
		t.Fatal("an existing installation got a stored choice")
	}
	//new installation: HTTPS, and the same on the next start
	fresh := filepath.Join(t.TempDir(), "conf")
	check(fresh, false, ModeOff, true, ModeAuto, SourceSetting)
	check(fresh, false, ModeOff, false, ModeAuto, SourceSetting)
	//the flag wins, both ways, and is not stored
	check(fresh, true, ModeOff, false, ModeOff, SourceFlag)
	check(old, true, ModeAuto, false, ModeAuto, SourceFlag)
	flagged := t.TempDir()
	check(flagged, true, ModeOff, true, ModeOff, SourceFlag)
	if _, found, _ := LoadSetting(flagged); found {
		t.Fatal("the flag was stored")
	}
	//switched in the admin interface, and undone
	if err := SaveSetting(old, ModeAuto); err != nil {
		t.Fatal(err)
	}
	check(old, false, ModeOff, false, ModeAuto, SourceSetting)
	SaveSetting(old, ModeOff)
	check(old, false, ModeOff, false, ModeOff, SourceSetting)
	if SaveSetting(old, ModeCustom) == nil {
		t.Fatal("only auto and off are stored")
	}
	//damaged: keep HTTPS and say so
	os.WriteFile(filepath.Join(old, SettingFileName), []byte("{"), 0600)
	if m, _, err := Resolve(old, false, ModeOff, false); m != ModeAuto || err == nil {
		t.Fatal("damaged setting", m, err)
	}
}
