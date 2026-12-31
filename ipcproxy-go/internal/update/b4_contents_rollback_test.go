package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

func TestDirectLayoutFreshContentsDirRemovedOnRollback(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "")
	f := newTestFixture(t)
	withEphemeralVerify(t, f.priv, f.trustKey)

	const (
		origVer = "0.59.160"
		nextVer = "0.59.161"
	)
	archive := buildReleaseTarGzWithNotice(t, nextVer, []byte("new-exe"), []byte("new-notice"))
	srv, _ := f.makeReleaseServer(t, nextVer, archive, archive)

	var calls atomic.Int32
	selfCheck := func(_ context.Context, _ string) error {
		if calls.Add(1) == 1 {
			return nil
		}
		return errors.New("boom-live-selfcheck")
	}

	tmp := t.TempDir()
	_, err := Run(context.Background(), Options{
		BaseURL:        srv.URL,
		ExePath:        f.exePath,
		CurrentVersion: origVer,
		GOOS:           "linux",
		GOARCH:         "amd64",
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     srv.Client(),
		SelfCheck:      selfCheck,
		JournalPath:    filepath.Join(tmp, "orchestrator", "update-state.json"),
		AgyHomeDir:     filepath.Join(tmp, "home"),
		AgyPluginRoot:  filepath.Join(tmp, "plugin"),
	})
	if _, ok := IsRollbackError(err); !ok {
		t.Fatalf("expected *RollbackError, got %T (%v)", err, err)
	}
	orphanedContents := filepath.Join(f.installDir, "_a4sx-"+nextVer+"-a1b2c3d4")
	if _, serr := os.Lstat(orphanedContents); !os.IsNotExist(serr) {
		t.Fatalf("expected freshly placed contents dir %s to be removed on rollback, lstat err=%v", orphanedContents, serr)
	}
}
