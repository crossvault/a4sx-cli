//go:build windows

package mesh

import (
	"fmt"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// W0b: on Windows the key files' ownership is their ACL (pf.OwnedPrivateFile on the open handle). An identity made
// in a fresh private folder loads; once key.pem lets Everyone read it, load refuses with Python's text.
func TestIdentityOnWindowsLoadsPrivateAndRefusesWide(t *testing.T) {
	d := filepath.Join(t.TempDir(), "id")
	if _, err := LoadOrCreateIdentity(d); err != nil {
		t.Fatalf("a fresh identity in a private folder: %v", err)
	}
	if !pf.OwnedPrivatePath(d, 0o077) {
		t.Fatal("the identity folder is not private")
	}
	key := filepath.Join(d, "key.pem")
	if !pf.OwnedPrivatePath(key, 0o077) {
		t.Fatal("key.pem is not private")
	}
	me, _ := pf.UserSID()
	sd, _ := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + me + ")(A;;FR;;;WD)")
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(key, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	_, err := LoadOrCreateIdentity(d)
	if want := fmt.Sprintf(KeyFileNotPrivateWindowsText, key); err == nil || err.Error() != want {
		t.Fatalf("got %v, want %q", err, want)
	}
}
