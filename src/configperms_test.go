package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestConfigFilesWithSecretsAreOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes")
	}
	conf := filepath.Join(t.TempDir(), "conf")
	os.MkdirAll(filepath.Join(conf, "proxy"), 0o775)
	os.Chmod(conf, 0o775)
	old := filepath.Join(conf, "proxy", "a.config")
	os.WriteFile(old, []byte("{}"), 0o600)
	os.Chmod(old, 0o755)
	tightenConfigPermissions(conf)
	mode := func(p string) os.FileMode {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	if mode(conf) != 0o750 || mode(old) != 0o600 {
		t.Fatalf("conf %o, rule %o", mode(conf), mode(old))
	}
}
