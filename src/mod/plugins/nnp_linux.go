//go:build linux

package plugins

import (
	"os"
	"os/exec"
)

// setNoNewPrivs makes cmd start through "setpriv --no-new-privs" (util-linux), which sets the no_new_privs bit
// (prctl PR_SET_NO_NEW_PRIVS) and then replaces itself with the plugin: the plugin and everything it starts can
// never gain privileges through a set-uid program or file capabilities. It does not limit what the plugin can do
// with the rights it already has (docs/guides/plugins-and-privileges.md). Go's os/exec cannot set the bit itself.
// It returns a note when the bit could not be arranged (no setpriv on this host): the plugin then starts
// without it, because a hardening step must not be the reason a plugin does not run.
func setNoNewPrivs(cmd *exec.Cmd) (problem string) {
	// a file that is missing or not executable must still fail at Start, as before (not later, inside setpriv)
	if st, err := os.Stat(cmd.Path); err != nil || st.IsDir() || st.Mode().Perm()&0111 == 0 {
		return ""
	}
	sp, err := exec.LookPath("setpriv")
	if err != nil {
		return "no_new_privs is NOT set: setpriv (util-linux) was not found on this host"
	}
	cmd.Args = append([]string{sp, "--no-new-privs", "--", cmd.Path}, cmd.Args[1:]...)
	cmd.Path = sp
	return ""
}
