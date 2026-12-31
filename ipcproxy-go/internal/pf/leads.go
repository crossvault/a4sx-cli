package pf

import (
	"errors"
	"os"
	"path/filepath"
)

// LeadsNowhere is ipc_proxy.leads_nowhere: path isn't found; is that because a part of it is there and can't be followed (a
// link to a place that isn't there or back to itself), is a file where a folder has to be, can't be looked at, or its drive
// is away? False: it simply doesn't exist.
//
// It goes from the end up to the first part that is there: what is above it may be refused (a server's \\server\home$).
func LeadsNowhere(path string) bool {
	if p, err := filepath.Abs(path); err == nil {
		path = p
	}
	for p := filepath.Clean(path); ; p = filepath.Dir(p) {
		if _, err := lstat(p); err == nil {
			fi, err := os.Stat(p)
			return err != nil || (!fi.IsDir() && p != filepath.Clean(path)) // (Windows: what is below a file isn't found)
		} else if !errors.Is(err, os.ErrNotExist) {
			return true
		} else if filepath.Dir(p) == p {
			return true // Windows: the drive or the server itself is away
		}
	}
}

var lstat = os.Lstat // a test makes it answer as Windows does
