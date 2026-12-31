//go:build windows

package update

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"golang.org/x/sys/windows"
)

func TestDirectLayoutRestoreContentsLockedExeRemovesFreshBuildID(t *testing.T) {
	const nextVer = "0.59.161"
	const freshContents = "_a4sx-" + nextVer + "-a1b2c3d4"

	f := newTestFixture(t)
	withEphemeralVerify(t, f.priv, f.trustKey)
	archive := buildValidReleaseTarGz(t, nextVer, []byte("new-exe-bytes"))
	srv, _ := f.makeReleaseServer(t, nextVer, archive, archive)

	ep, err := windows.UTF16PtrFromString(f.exePath)
	if err != nil {
		t.Fatal(err)
	}
	// Hold exePath open with FILE_SHARE_READ only (no FILE_SHARE_DELETE) so rename-aside fails.
	h, err := windows.CreateFile(ep, windows.GENERIC_READ, windows.FILE_SHARE_READ,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("CreateFile lock on exePath: %v", err)
	}
	defer windows.CloseHandle(h)

	_, runErr := Run(context.Background(), Options{
		BaseURL:        srv.URL,
		ExePath:        f.exePath,
		CurrentVersion: "0.59.160",
		GOOS:           "linux",
		GOARCH:         "amd64",
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     srv.Client(),
		SelfCheck:      func(context.Context, string) error { return nil },
	})
	_ = windows.CloseHandle(h)
	if runErr == nil {
		t.Fatal("expected Run to fail while exePath is locked without FILE_SHARE_DELETE")
	}
	destContents := filepath.Join(f.installDir, freshContents)
	if _, statErr := os.Lstat(destContents); !os.IsNotExist(statErr) {
		t.Fatalf("fresh contents dir leaked after locked-exe swap failure: %s (statErr=%v)", destContents, statErr)
	}
	gotExe, rerr := os.ReadFile(f.exePath)
	if rerr != nil || !bytes.Equal(gotExe, f.origBytes) {
		t.Fatalf("original exe not intact: err=%v got=%q", rerr, gotExe)
	}
}
