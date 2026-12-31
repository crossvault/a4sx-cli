package update

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

func buildReleaseTarGzWithNotice(t *testing.T, version string, exeBytes, noticeBytes []byte) []byte {
	t.Helper()
	contentsDir := "_a4sx-" + version + "-a1b2c3d4"
	return buildTarGz(t, []tarEntry{
		{name: binNoticeName, typeflag: tar.TypeReg, mode: 0o644, body: noticeBytes},
		{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: exeBytes},
		{name: contentsDir, typeflag: tar.TypeDir, mode: 0o755},
		{name: contentsDir + "/lib.dat", typeflag: tar.TypeReg, mode: 0o644, body: []byte("bundle-data")},
	})
}

func assertNoNoticeBackups(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), ".old."+binNoticeName+".") {
			t.Fatalf("leftover NOTICE backup file in %s: %s", dir, ent.Name())
		}
	}
}

func TestDirectLayoutNoticeRollback(t *testing.T) {
	const (
		origVer = "0.59.160"
		nextVer = "0.59.161"
	)
	origNotice := []byte("original-notice-v0.59.160\nline-two\n")
	newNotice := []byte("new-notice-v0.59.161\n")
	newExeBytes := []byte("new-a4sx-binary-v0.59.161")

	cases := []struct {
		name      string
		hadNotice bool
		mode      string // "swap_fail", "selfcheck_fail", "success"
	}{
		{name: "existing_notice_restored_on_swap_fail", hadNotice: true, mode: "swap_fail"},
		{name: "existing_notice_restored_on_selfcheck_fail", hadNotice: true, mode: "selfcheck_fail"},
		{name: "new_notice_removed_on_swap_fail", hadNotice: false, mode: "swap_fail"},
		{name: "new_notice_removed_on_selfcheck_fail", hadNotice: false, mode: "selfcheck_fail"},
		{name: "existing_notice_replaced_cleanly_on_success", hadNotice: true, mode: "success"},
		{name: "new_notice_installed_cleanly_on_success", hadNotice: false, mode: "success"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(RollbackJournalEnv, "")
			f := newTestFixture(t)
			withEphemeralVerify(t, f.priv, f.trustKey)

			noticePath := filepath.Join(f.installDir, binNoticeName)
			if tc.hadNotice {
				if err := os.WriteFile(noticePath, origNotice, 0o644); err != nil {
					t.Fatalf("write original NOTICE: %v", err)
				}
			}

			archive := buildReleaseTarGzWithNotice(t, nextVer, newExeBytes, newNotice)
			srv, _ := f.makeReleaseServer(t, nextVer, archive, archive)

			var calls atomic.Int32
			selfCheckErr := errors.New("boom-live-selfcheck")
			selfCheck := func(_ context.Context, path string) error {
				n := calls.Add(1)
				switch tc.mode {
				case "swap_fail":
					if n == 1 {
						// Remove the live exe after layout validation and before swap so
						// replaceAndVerifyWithPrev fails during exe swap (after NOTICE placement).
						if rerr := os.Remove(f.exePath); rerr != nil {
							t.Fatalf("remove live exe to simulate swap failure: %v", rerr)
						}
					}
					return nil
				case "selfcheck_fail":
					if n == 1 {
						return nil
					}
					return selfCheckErr
				case "success":
					return nil
				default:
					t.Fatalf("unknown mode %q", tc.mode)
					return nil
				}
			}

			tmp := t.TempDir()
			res, err := Run(context.Background(), Options{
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

			assertNoNoticeBackups(t, f.installDir)

			switch tc.mode {
			case "swap_fail":
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("expected primary os.ErrNotExist from exe swap, got %v", err)
				}
				if calls.Load() != 1 {
					t.Fatalf("expected only staged self-check to run, got %d calls", calls.Load())
				}
			case "selfcheck_fail":
				re, ok := IsRollbackError(err)
				if !ok {
					t.Fatalf("expected *RollbackError, got %T (%v)", err, err)
				}
				if !errors.Is(err, ErrSelfCheckFailed) || !errors.Is(re, selfCheckErr) {
					t.Fatalf("primary self-check error masked: err=%v cause=%v", err, re.Cause)
				}
				assertOrigExeIntact(t, f.exePath, f.origBytes)
			case "success":
				if err != nil {
					t.Fatalf("Run failed: %v", err)
				}
				if res.Version != nextVer {
					t.Fatalf("Version = %q, want %q", res.Version, nextVer)
				}
				gotNotice, rerr := os.ReadFile(noticePath)
				if rerr != nil {
					t.Fatalf("read installed NOTICE: %v", rerr)
				}
				if !bytes.Equal(gotNotice, newNotice) {
					t.Fatalf("installed NOTICE = %q, want %q", gotNotice, newNotice)
				}
				gotExe, rerr := os.ReadFile(f.exePath)
				if rerr != nil {
					t.Fatalf("read installed exe: %v", rerr)
				}
				if !bytes.Equal(gotExe, newExeBytes) {
					t.Fatalf("installed exe = %q, want %q", gotExe, newExeBytes)
				}
				return
			}

			// Verify NOTICE state after rollback.
			if tc.hadNotice {
				gotNotice, rerr := os.ReadFile(noticePath)
				if rerr != nil {
					t.Fatalf("expected original NOTICE to be restored, read err=%v", rerr)
				}
				if !bytes.Equal(gotNotice, origNotice) {
					t.Fatalf("restored NOTICE = %q, want %q", gotNotice, origNotice)
				}
			} else {
				if _, serr := os.Lstat(noticePath); !os.IsNotExist(serr) {
					t.Fatalf("expected newly placed NOTICE to be removed on failure, lstat err=%v", serr)
				}
			}
		})
	}
}
