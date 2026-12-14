package plugins

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultVerifyModeIsEnforce(t *testing.T) {
	m := newDefaultsManager(t)
	s := m.Settings()
	if s.VerifyMode != VerifyEnforce || s.AllowUnsignedSources {
		t.Fatalf("fresh install: want enforce and no unsigned sources, got %+v", s)
	}
}

func unsignedEntry() *DownloadablePlugin {
	return &DownloadablePlugin{Signature: SigUnsigned, Source: "https://third.party.test/index.json"}
}

func TestEnforceOffWarnForUnsignedSources(t *testing.T) {
	m := newDefaultsManager(t)
	e := unsignedEntry()
	r := m.installBlockedReason(e)
	if r == "" || !strings.Contains(r, "not signed") || !strings.Contains(r, "Allow add-ons from sources that are not signed") {
		t.Fatalf("enforce must refuse an unsigned source and say what can be done, got %q", r)
	}
	for _, mode := range []string{VerifyWarn, VerifyOff} {
		if err := m.SetSettings(func(s *ManagerSettings) { s.VerifyMode = mode }); err != nil {
			t.Fatal(err)
		}
		if got := m.installBlockedReason(e); got != "" {
			t.Fatalf("%s: unsigned source must be installable, got %q", mode, got)
		}
	}
}

func TestAllowUnsignedSourcesOnlyOpensUnsigned(t *testing.T) {
	m := newDefaultsManager(t)
	if err := m.SetSettings(func(s *ManagerSettings) { s.AllowUnsignedSources = true }); err != nil {
		t.Fatal(err)
	}
	if got := m.installBlockedReason(unsignedEntry()); got != "" {
		t.Fatalf("with the setting on, unsigned must pass, got %q", got)
	}
	for _, sig := range []string{SigBad, SigReplayed, SigDowngraded, SigMissing, SigNoKey} {
		e := &DownloadablePlugin{Signature: sig, Source: "https://third.party.test/index.json"}
		if got := m.installBlockedReason(e); got == "" {
			t.Fatalf("%s must stay refused even with unsigned sources allowed", sig)
		}
	}
}

func TestDunreeStoreUsesEmbeddedKeyWithoutConfiguration(t *testing.T) {
	m := newDefaultsManager(t)
	fp := m.sourceKeyFingerprint(DunreeAddonStoreIndexURL)
	if fp == "" {
		t.Fatal("the Dunree add-on store must be checked with the built-in key")
	}
	if m.sourceKeyFingerprint("https://third.party.test/index.json") != "" {
		t.Fatal("a third-party index has no key unless the administrator sets one")
	}
	e := &DownloadablePlugin{Signature: SigSigned, Source: DunreeAddonStoreIndexURL, verifiedKey: fp}
	if got := m.installBlockedReason(e); got != "" {
		t.Fatalf("a Dunree store entry verified with the built-in key must install, got %q", got)
	}
}

func writeOldSettings(t *testing.T, m *Manager, rec ManagerSettings) {
	t.Helper()
	m.Options.Database.NewTable(settingsDBTable)
	if err := m.Options.Database.Write(settingsDBTable, settingsDBKey, rec); err != nil {
		t.Fatal(err)
	}
}

func TestMigrationMovesOldDefaultWarnToEnforceOnce(t *testing.T) {
	m := newDefaultsManager(t)
	writeOldSettings(t, m, ManagerSettings{VerifyMode: VerifyWarn, AutoRollback: true})
	s := m.Settings()
	if s.VerifyMode != VerifyEnforce || s.VerifyNotice != VerifyNoticeEnforce || !s.AutoRollback {
		t.Fatalf("old default must move to enforce with a notice and keep other settings: %+v", s)
	}
	// stored, so a restart does not do it again or lose the notice
	m2 := newDefaultsManager(t)
	m2.Options.Database = m.Options.Database
	if got := m2.Settings(); got.VerifyMode != VerifyEnforce || got.VerifyNotice != VerifyNoticeEnforce {
		t.Fatalf("migration not stored: %+v", got)
	}
	if err := m.SetSettings(func(s *ManagerSettings) { s.VerifyNotice = "" }); err != nil {
		t.Fatal(err)
	}
	m3 := newDefaultsManager(t)
	m3.Options.Database = m.Options.Database
	if got := m3.Settings(); got.VerifyNotice != "" || got.VerifyMode != VerifyEnforce {
		t.Fatalf("the notice must stay dismissed: %+v", got)
	}
}

func TestMigrationRespectsExplicitChoices(t *testing.T) {
	for _, mode := range []string{VerifyOff, VerifyWarn} {
		m := newDefaultsManager(t)
		writeOldSettings(t, m, ManagerSettings{VerifyMode: mode, VerifyModeChosen: true})
		if s := m.Settings(); s.VerifyMode != mode || s.VerifyNotice != "" {
			t.Fatalf("explicit %s must stay: %+v", mode, s)
		}
	}
	// stored "off" or "enforce" from before the flag existed can only be a choice
	m := newDefaultsManager(t)
	writeOldSettings(t, m, ManagerSettings{VerifyMode: VerifyOff})
	if s := m.Settings(); s.VerifyMode != VerifyOff {
		t.Fatalf("off must stay: %+v", s)
	}
	// choosing warn through the settings counts as a choice, also after a restart
	m = newDefaultsManager(t)
	if err := m.SetSettings(func(s *ManagerSettings) { s.VerifyMode = VerifyWarn }); err != nil {
		t.Fatal(err)
	}
	m2 := newDefaultsManager(t)
	m2.Options.Database = m.Options.Database
	if s := m2.Settings(); s.VerifyMode != VerifyWarn {
		t.Fatalf("chosen warn must survive a restart: %+v", s)
	}
}

func TestLegacyStoreMigrationDoesNotAllowUnsignedInstalls(t *testing.T) {
	m := newDefaultsManager(t)
	m.Options.ExistingInstall = true
	m.migrateStoreSources()
	found := false
	for _, u := range m.getCustomStoreURLs() {
		found = found || u == LegacyZoraxyStoreIndexURL // legacy-compat
	}
	if LegacyZoraxyStoreIndexURL != "" && !found { // legacy-compat
		t.Fatal("test setup: the legacy source should have been migrated")
	}
	if m.Settings().AllowUnsignedSources {
		t.Fatal("the migration must not switch unsigned sources on")
	}
	e := &DownloadablePlugin{Signature: SigUnsigned, Source: LegacyZoraxyStoreIndexURL} // legacy-compat
	if m.installBlockedReason(e) == "" {
		t.Fatal("an add-on of the migrated legacy store must be refused until the administrator allows unsigned sources")
	}
}

func TestRefusedInstallMessageIsPlain(t *testing.T) {
	m := newDefaultsManager(t)
	_, err := m.stageDownload(&DownloadablePlugin{
		Signature:    SigUnsigned,
		Source:       "https://third.party.test/index.json",
		DownloadURLs: map[string]string{platformKey(): "https://third.party.test/x"},
	}, "someplugin", "someplugin")
	if err == nil || !strings.Contains(err.Error(), "not signed") || strings.Contains(err.Error(), "enforce") {
		t.Fatalf("refusal must be plain words, got %v", err)
	}
}

// An installed plugin keeps running when the default (enforce that nobody chose)
// applies, even if its program file differs from the install record.
func TestInstalledPluginsStillStartUnderTheDefaultEnforce(t *testing.T) {
	f := newStoreFix(t)
	priv, pub := f.keys("k")
	p1 := goodV1(t, "keeps")
	f.publishSigned("index.json", priv, 1, p1)
	m := storeManager(t, f, "index.json")
	setVerify(t, m, VerifyWarn, pub)
	sync1(t, m)
	if err := installByID(m, p1.id()); err != nil {
		t.Fatal(err)
	}
	p, _ := m.GetPluginByID(p1.id())
	bin := filepath.Join(p.RootDir, "keeps")
	if err := os.WriteFile(bin, chaosVariant(t, "version=1.0.0\nname=changed by hand"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Back to what an old install looks like after the migration: enforce, nobody chose it
	m.settings.mu.Lock()
	m.settings.val.VerifyMode, m.settings.val.VerifyModeChosen = VerifyEnforce, false
	m.settings.mu.Unlock()
	if _, err := m.checkBinaryBeforeLoad(filepath.Base(p.RootDir), p.RootDir); err != nil {
		t.Fatalf("a installed plugin must still be loaded at boot: %v", err)
	}
	mustStart(t, m, p)
	waitHealth(t, p, HealthOK)
	m.StopPlugin(p1.id())

	// A new install is still gated by the same setting
	if r := m.installBlockedReason(&DownloadablePlugin{Signature: SigUnsigned, Source: "https://x.test/i.json"}); r == "" {
		t.Fatal("new installs from unsigned sources must be refused")
	}
	// ...and an explicit choice of enforce is the strict mode
	if err := m.SetSettings(func(s *ManagerSettings) { s.VerifyMode, s.VerifyModeChosen = VerifyEnforce, true }); err != nil {
		t.Fatal(err)
	}
	if err := m.StartPlugin(p1.id()); err == nil {
		t.Fatal("explicit enforce must not start a changed program file")
	}
}
