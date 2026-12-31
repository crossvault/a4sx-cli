//go:build windows

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func doctorSkipEntry(p string, fi os.FileInfo) bool {
	m := fi.Mode()
	if m&os.ModeSymlink != 0 || (!m.IsDir() && !m.IsRegular()) {
		return true
	}
	if wp, err := windows.UTF16PtrFromString(p); err == nil {
		if attrs, err := windows.GetFileAttributes(wp); err == nil && attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return true
		}
	}
	return false
}

func doctorEntryProblem(p string, _ os.FileInfo, isDir bool) string {
	if !pf.OwnedPrivatePath(p, 0o077) {
		return cli.DoctorProblemNotPrivate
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
	me, err := pf.UserSID()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(pf.PrivateSDDL(me, isDir))
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return errors.New("missing_dacl")
	}
	return windows.SetNamedSecurityInfo(
		p,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	)
}
