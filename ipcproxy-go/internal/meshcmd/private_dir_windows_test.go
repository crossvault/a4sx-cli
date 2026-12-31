//go:build windows

package meshcmd

import (
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

func makePrivateTestDir(t *testing.T, dir string) {
	t.Helper()
	me, err := pf.UserSID()
	if err != nil {
		t.Fatalf("pf.UserSID(): %v", err)
	}
	sd, err := windows.SecurityDescriptorFromString(pf.PrivateSDDL(me, true))
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString: %v", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("sd.DACL(): %v", err)
	}
	if err := windows.SetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	); err != nil {
		t.Fatalf("SetNamedSecurityInfo(%q): %v", dir, err)
	}
}
