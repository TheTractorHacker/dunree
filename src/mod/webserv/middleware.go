package webserv

import (
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/TheTractorHacker/dunree/mod/utils"
)

// Convert a request path (e.g. /index.html) into physical path on disk
func (ws *WebServer) resolveFileDiskPath(requestPath string) string {
	fileDiskpath := filepath.Join(ws.option.WebRoot, "html", requestPath)

	//Force convert it to slash even if the host OS is on Windows
	fileDiskpath = filepath.Clean(fileDiskpath)
	fileDiskpath = strings.ReplaceAll(fileDiskpath, "\\", "/")
	return fileDiskpath

}

// File server middleware to handle directory listing (and future expansion)
func (ws *WebServer) fsMiddleware(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hiddenPath(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		if !ws.option.EnableDirectoryListing {
			if strings.HasSuffix(r.URL.Path, "/") {
				//This is a folder. Let check if index exists
				if utils.FileExists(filepath.Join(ws.resolveFileDiskPath(r.URL.Path), "index.html")) {

				} else if utils.FileExists(filepath.Join(ws.resolveFileDiskPath(r.URL.Path), "index.htm")) {

				} else {
					http.NotFound(w, r)
					return
				}
			}
		}

		h.ServeHTTP(w, r)
	})
}

// hiddenName reports a file or folder whose name starts with a dot (.env, .git ...). They are never served.
// ".well-known" is the one that is meant to be public
func hiddenName(name string) bool {
	return strings.HasPrefix(name, ".") && name != ".well-known" && name != "."
}

func hiddenPath(p string) bool {
	for _, seg := range strings.FieldsFunc(p, func(c rune) bool { return c == '/' || c == '\\' }) {
		if hiddenName(seg) {
			return true
		}
	}
	return false
}

// noDotFiles leaves hidden files out of directory listings and refuses to open them
type noDotFiles struct{ fs http.FileSystem }

func (n noDotFiles) Open(name string) (http.File, error) {
	if hiddenPath(name) {
		return nil, os.ErrNotExist
	}
	f, err := n.fs.Open(name)
	if err != nil {
		return nil, err
	}
	return noDotDir{f}, nil
}

type noDotDir struct{ http.File }

func (d noDotDir) Readdir(count int) ([]fs.FileInfo, error) {
	entries, err := d.File.Readdir(count)
	kept := entries[:0]
	for _, e := range entries {
		if !hiddenName(e.Name()) {
			kept = append(kept, e)
		}
	}
	return kept, err
}
