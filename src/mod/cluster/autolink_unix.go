//go:build !windows

package cluster

import (
	"os"
	"syscall"
)

// ownerTrusted: the file belongs to root or to the user Dunree runs as.
func ownerTrusted(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	uid := uint32(os.Getuid())
	return st.Uid == 0 || st.Uid == uid
}

// dirTrusted: the request folder is a real folder (not a link), closed to
// everyone else, and belongs to root or to the user Dunree runs as.
func dirTrusted(dir string) bool {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return false
	}
	return fi.Mode().Perm()&0o077 == 0 && ownerTrusted(fi)
}
