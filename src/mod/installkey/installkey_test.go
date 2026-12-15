package installkey

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

type logs struct {
	mu   sync.Mutex
	list []string
}

func (l *logs) f(format string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.list = append(l.list, strings.TrimSpace(format))
}
func (l *logs) has(sub string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.list {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func validHex(t *testing.T, s string) {
	t.Helper()
	if b, err := hex.DecodeString(s); err != nil || len(b) != 32 {
		t.Fatalf("not a 32 byte hex secret: %q", s)
	}
}

func TestFreshInstallCreatesPrivateFile(t *testing.T) {
	dir := t.TempDir()
	var l logs
	s, persisted := LoadOrCreate(dir, l.f)
	validHex(t, s)
	if !persisted {
		t.Fatal("secret not persisted")
	}
	st, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", st.Mode().Perm())
	}
	if !l.has("created") {
		t.Errorf("creation not logged: %v", l.list)
	}
	//no temporary files are left behind
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if e.Name() != FileName {
			t.Errorf("leftover file %s", e.Name())
		}
	}
}

// Upgrade: a config folder of an older version has no key file; the first start creates it, later starts keep it.
func TestUpgradeFromFolderWithoutKeyThenStable(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "sys.uuid"), []byte("11111111-2222-3333-4444-555555555555"), 0o644)
	first, _ := LoadOrCreate(dir, nil)
	for i := 0; i < 5; i++ {
		again, persisted := LoadOrCreate(dir, nil)
		if again != first || !persisted {
			t.Fatalf("start %d changed the secret", i)
		}
	}
	if strings.Contains(first, "11111111") {
		t.Fatal("secret derived from the uuid")
	}
}

func TestExistingFileIsNeverRegenerated(t *testing.T) {
	dir := t.TempDir()
	want := strings.Repeat("ab", 32)
	os.WriteFile(filepath.Join(dir, FileName), []byte(want+"\n"), 0o600)
	got, _ := LoadOrCreate(dir, nil)
	if got != want {
		t.Fatalf("got %s", got)
	}
}

func TestLaxModeIsTightened(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix modes")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, FileName)
	os.WriteFile(p, []byte(strings.Repeat("cd", 32)), 0o644)
	LoadOrCreate(dir, nil)
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
}

func TestCorruptOrShortFileIsReplacedWithLog(t *testing.T) {
	for name, content := range map[string]string{"short": "abcd", "empty": "", "notHex": strings.Repeat("zz", 32), "tooLong": strings.Repeat("ab", 40)} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, FileName)
			os.WriteFile(p, []byte(content), 0o600)
			var l logs
			s, persisted := LoadOrCreate(dir, l.f)
			validHex(t, s)
			if !persisted || !l.has("damaged") {
				t.Fatalf("persisted=%v logs=%v", persisted, l.list)
			}
			if b, _ := os.ReadFile(p); strings.TrimSpace(string(b)) != s {
				t.Fatal("file does not hold the returned secret")
			}
			if again, _ := LoadOrCreate(dir, nil); again != s {
				t.Fatal("not stable after replacement")
			}
		})
	}
}

func TestConcurrentFirstStartAgrees(t *testing.T) {
	dir := t.TempDir()
	const n = 24
	out := make([]string, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			out[i], _ = LoadOrCreate(dir, nil)
		}(i)
	}
	close(start)
	wg.Wait()
	for _, s := range out {
		validHex(t, s)
		if s != out[0] {
			t.Fatalf("concurrent starts disagree: %s vs %s", s, out[0])
		}
	}
}

// Two processes cannot share the in-process mutex; simulate the loser of the race by pre-creating the file between
// the check and the link: writeSecret must not clobber it.
func TestCreateDoesNotClobberWinner(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, FileName)
	winner := strings.Repeat("ef", 32)
	os.WriteFile(p, []byte(winner+"\n"), 0o600)
	if err := writeSecret(p, strings.Repeat("01", 32), false); err != nil {
		t.Fatal(err)
	}
	if got, st := readSecret(p); st != stateValid || got != winner {
		t.Fatalf("winner was replaced: %s", got)
	}
}

func TestReadOnlyFolderFallsBackToMemoryNotUUID(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a non-root unix user")
	}
	dir := t.TempDir()
	os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	var l logs
	s, persisted := LoadOrCreate(dir, l.f)
	validHex(t, s)
	if persisted {
		t.Fatal("reported persisted in a read-only folder")
	}
	if !l.has("cannot write") {
		t.Fatalf("no loud log: %v", l.list)
	}
	if again, _ := LoadOrCreate(dir, nil); again != s {
		t.Fatal("the in-memory secret changed within one run")
	}
	if _, err := os.Stat(filepath.Join(dir, FileName)); err == nil {
		t.Fatal("file created in a read-only folder?")
	}
}

func TestMissingFolderFallsBack(t *testing.T) {
	s, persisted := LoadOrCreate(filepath.Join(t.TempDir(), "nope", "deeper"), nil)
	validHex(t, s)
	if persisted {
		t.Fatal("persisted into a missing folder")
	}
}

func TestDeriveSeparatesPurposes(t *testing.T) {
	s := strings.Repeat("11", 32)
	a, b := KeyMaterial(s, "captcha-session"), KeyMaterial(s, "lb-sticky-session")
	if a == b || len(a) != 64 {
		t.Fatalf("purposes not separated: %s %s", a, b)
	}
	if KeyMaterial(s, "captcha-session") != a {
		t.Fatal("not deterministic")
	}
	if KeyMaterial(strings.Repeat("22", 32), "captcha-session") == a {
		t.Fatal("secret ignored")
	}
}
