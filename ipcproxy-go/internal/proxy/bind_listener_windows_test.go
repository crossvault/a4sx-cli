//go:build windows

package proxy

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

func makePathNonPrivate(t *testing.T, path string) {
	t.Helper()
	me, err := pf.UserSID()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + me + ")(A;;FR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	); err != nil {
		t.Fatal(err)
	}
}

func TestBindListenerRefusesReparseJunctionWindows(t *testing.T) {
	p, regDir, sockPath := newBindTestProxy(t)
	targetDir := filepath.Join(regDir, "jtarget")
	if err := pf.MkdirPrivate(targetDir); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", sockPath, targetDir).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, string(out))
	}

	ln, code, msg, berr := p.bindListenerErr()
	if ln != nil {
		ln.Close()
		t.Fatal("removed a Windows NTFS junction at socket path")
	}
	wantMsg := fmt.Sprintf(NotOurSocketText, sockPath)
	if berr != nil || code != ExitConfig || msg != wantMsg {
		t.Fatalf("got (code=%d, msg=%q, err=%v), want (code=%d, msg=%q, err=nil)", code, msg, berr, ExitConfig, wantMsg)
	}
	if _, err := os.Lstat(sockPath); err != nil {
		t.Fatalf("junction was removed: %v", err)
	}
}
