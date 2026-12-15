package plugins

import "testing"

// A NEW installation starts with isolated plugin pages; an existing one, one with a record and one that cannot
// use the extra port are left as they are.
func TestIsolatedUIDefaultForNewInstalls(t *testing.T) {
	m := newDefaultsManager(t)
	m.Options.IsolatedUIOnForNewInstall = true
	m.Options.IsolatedUIDefaultListen = ":8001"
	if s := m.Settings(); !s.IsolatePluginUI {
		t.Fatalf("a new install must start with isolated plugin pages: %+v", s)
	}
	// it is stored: a restart reads the same, and the administrator's later choice is kept
	m2 := newDefaultsManager(t)
	m2.Options.Database = m.Options.Database
	m2.Options.IsolatedUIOnForNewInstall = true
	m2.Options.IsolatedUIDefaultListen = ":8001"
	m2.Options.ExistingInstall = true //the second start of the same install
	if !m2.Settings().IsolatePluginUI {
		t.Fatal("the stored default was lost at the next start")
	}
	if err := m2.SetSettings(func(s *ManagerSettings) { s.IsolatePluginUI = false }); err != nil {
		t.Fatal(err)
	}
	m3 := newDefaultsManager(t)
	m3.Options.Database = m.Options.Database
	m3.Options.IsolatedUIOnForNewInstall = true
	m3.Options.IsolatedUIDefaultListen = ":8001"
	m3.Options.ExistingInstall = true
	if m3.Settings().IsolatePluginUI {
		t.Fatal("an administrator's choice to turn it off was overridden")
	}
}

func TestIsolatedUIDefaultNotForExistingOrUnsuitable(t *testing.T) {
	for name, set := range map[string]func(o *ManagerOptions){
		"existing install":  func(o *ManagerOptions) { o.ExistingInstall = true },
		"caller says no":    func(o *ManagerOptions) { o.IsolatedUIOnForNewInstall = false },
		"no listen address": func(o *ManagerOptions) { o.IsolatedUIDefaultListen = "" },
	} {
		m := newDefaultsManager(t)
		m.Options.IsolatedUIOnForNewInstall = true
		m.Options.IsolatedUIDefaultListen = ":8001"
		set(m.Options)
		if m.Settings().IsolatePluginUI {
			t.Errorf("%s: isolation must stay off", name)
		}
	}
	// an install that already has a record from an older version stays as it is
	m := newDefaultsManager(t)
	m.Options.IsolatedUIOnForNewInstall = true
	m.Options.IsolatedUIDefaultListen = ":8001"
	writeOldSettings(t, m, ManagerSettings{VerifyMode: VerifyEnforce, VerifyModeChosen: true})
	if m.Settings().IsolatePluginUI {
		t.Fatal("an install with stored settings must not be switched")
	}
}
