//go:build linux

package plugins

import (
	"os/exec"
	"strings"
	"testing"
)

func nnpOf(t *testing.T, apply bool) string {
	t.Helper()
	cmd := exec.Command("sh", "-c", "grep NoNewPrivs /proc/self/status")
	if apply {
		_ = setNoNewPrivs(cmd)
	}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(strings.Fields(string(out)), " ")
}

func TestPluginsStartWithNoNewPrivs(t *testing.T) {
	if got := nnpOf(t, true); got != "NoNewPrivs: 1" {
		t.Fatalf("with setNoNewPrivs: %q", got)
	}
	if got := nnpOf(t, false); got == "NoNewPrivs: 1" {
		t.Skip("the test process itself already has no_new_privs, nothing to compare with")
	}
}

func TestNoNewPrivsIsTheDefaultAndCanBeAllowed(t *testing.T) {
	m := newDefaultsManager(t)
	if !m.noNewPrivs() {
		t.Fatal("the default must be no_new_privs on")
	}
	m.Options.AllowNewPrivs = true
	if m.noNewPrivs() {
		t.Fatal("-plugin_allow_new_privs must turn it off")
	}
}
