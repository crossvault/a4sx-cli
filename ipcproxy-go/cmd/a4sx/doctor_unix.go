//go:build unix

package main

import (
	"os"
	"syscall"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func doctorSkipEntry(_ string, fi os.FileInfo) bool {
	m := fi.Mode()
	if m&os.ModeSymlink != 0 || (!m.IsDir() && !m.IsRegular()) {
		return true
	}
	if m.IsRegular() {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
			return true
		}
	}
	return false
}

func doctorEntryProblem(p string, fi os.FileInfo, isDir bool) string {
	me, err := pf.Uid()
	if err == nil && pf.FileUid(fi) != me {
		return cli.DoctorProblemNotOwned
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return cli.DoctorProblemWide
	}
	if isDir {
		if _, err := os.ReadDir(p); err != nil {
			return cli.DoctorProblemUnreadable
		}
		return ""
	}
	f, err := os.Open(p)
	if err != nil {
		return cli.DoctorProblemUnreadable
	}
	_ = f.Close()
	return ""
}

func doctorFixEntry(p string, isDir bool) error {
	mode := os.FileMode(0o600)
	if isDir {
		mode = 0o700
	}
	return os.Chmod(p, mode)
}
