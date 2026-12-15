//go:build !linux

package plugins

import "os/exec"

// setNoNewPrivs does nothing where there is no such thing (only Linux has no_new_privs)
func setNoNewPrivs(cmd *exec.Cmd) (problem string) { return "" }
