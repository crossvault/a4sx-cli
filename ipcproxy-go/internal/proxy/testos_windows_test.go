//go:build windows

package proxy

import (
	"os"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// widenForTest gives Everyone read access to path (a protected DACL: us full, Everyone read): what a group or
// other read bit is on POSIX, the thing the ownership checks must refuse.
func widenForTest(t *testing.T, path string) {
	t.Helper()
	me, err := pf.UserSID()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + me + ")(A;;FR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

// symlinkOrSkip is os.Symlink; Windows lets only privileged accounts (or Developer Mode) make one, so the test is
// skipped there when it can't.
func symlinkOrSkip(t *testing.T, oldname, newname string) {
	t.Helper()
	if err := os.Symlink(oldname, newname); err != nil {
		t.Skipf("this Windows account can't create symlinks: %v", err)
	}
}
