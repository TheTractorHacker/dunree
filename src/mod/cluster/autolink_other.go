//go:build windows

package cluster

import "os"

func ownerTrusted(fi os.FileInfo) bool { return true }

func dirTrusted(dir string) bool {
	fi, err := os.Lstat(dir)
	return err == nil && fi.IsDir()
}
