package plugins

import (
	"os"
	"syscall"
)

// writeExe writes a program file that a test runs soon after ("text file busy" fix).
//
// Linux refuses to run a file that some process still has open for writing. Go opens files close-on-exec, but a
// child that another goroutine of the same test process is starting (a plugin supervisor, a health probe, a
// plugin of an earlier step) inherits the descriptor between fork and exec, and keeps the file "busy" for those
// microseconds. When the test then runs the file it fails with ETXTBSY, only now and then, only when other work
// forks at the same moment (go test -p 1 ./... on a loaded host). Holding syscall.ForkLock for reading while the
// file is written and closed keeps every fork of this process out of that window, so the file is never inherited.
// The test itself still asserts the same things; only the race in preparing its input is removed.
func writeExe(path string, data []byte, perm os.FileMode) error {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	return os.WriteFile(path, data, perm)
}
