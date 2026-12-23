package logger

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogMessagesCannotStartTheirOwnLine(t *testing.T) {
	dir := t.TempDir()
	l, err := NewLogger("t", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.Log("auth", "nobody\n[2026-01-01] [auth] root logged in.\r\x1b[2J", nil, false)
	files, _ := filepath.Glob(filepath.Join(dir, "t*.log"))
	b, _ := os.ReadFile(files[0])
	if strings.Count(string(b), "\n") != 1 || strings.ContainsAny(string(b), "\r\x1b") {
		t.Fatalf("%q", b)
	}
}
