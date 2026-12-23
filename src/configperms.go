// Copyright (c) 2026 Foley IT. Part of Dunree, licensed under AGPL-3.0. This file is new in Dunree.

package main

import (
	"io/fs"
	"os"
	"path/filepath"
)

// tightenConfigPermissions takes away what older versions granted too widely: other local users lose access
// to the config folder, and files holding password hashes, keys or tokens become readable by their owner
// only. It never adds a permission. On Windows file modes do not work this way and nothing changes.
func tightenConfigPermissions(confFolder string) {
	limit := func(path string, keep fs.FileMode) {
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&^keep == 0 {
			return
		}
		if err := os.Chmod(path, info.Mode().Perm()&keep); err != nil && SystemWideLogger != nil {
			SystemWideLogger.PrintAndLog("config", "Unable to restrict the permissions of "+path, err)
		}
	}
	limit(confFolder, 0o750)
	limit(filepath.Join(confFolder, "proxy"), 0o750)
	for _, pattern := range []string{"proxy/*.config", "variables.json", "basicauth_lists.json"} {
		files, _ := filepath.Glob(filepath.Join(confFolder, filepath.FromSlash(pattern)))
		for _, f := range files {
			limit(f, 0o600)
		}
	}
}
