//go:build darwin

package install

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func tarGzAppBundleDir(t *testing.T, parentDir, bundleName string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	root := filepath.Join(parentDir, bundleName)
	err := filepath.Walk(root, func(p string, fi os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(parentDir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		var link string
		if fi.Mode()&os.ModeSymlink != 0 {
			link, err = os.Readlink(p)
			if err != nil {
				return err
			}
		}
		hdr, err := tar.FileInfoHeader(fi, link)
		if err != nil {
			return err
		}
		hdr.Name = rel
		if fi.IsDir() && !strings.HasSuffix(hdr.Name, "/") {
			hdr.Name += "/"
		}
		hdr.Format = tar.FormatPAX
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if fi.Mode().IsRegular() {
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if _, err := tw.Write(data); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("tarGzAppBundleDir: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}
	return buf.Bytes()
}

func buildRealSignedAppBundle(t *testing.T, parentDir, version string, sampleBin []byte) (string, bool) {
	t.Helper()
	appPath := filepath.Join(parentDir, DefaultMacAppDirName)
	contentsDir := filepath.Join(appPath, "Contents")
	macOSDir := filepath.Join(contentsDir, "MacOS")
	for _, d := range []string{appPath, contentsDir, macOSDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	plist, err := BuildInfoPlistXML(BundleSpec{
		BundleName: DefaultMacBundleName,
		BundleID:   DefaultMacBundleID,
		Executable: DefaultMacExecutable,
		Version:    version,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(contentsDir, "Info.plist"), plist, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(contentsDir, "PkgInfo"), []byte("APPL????"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, bin := range []string{DefaultMacExecutable, "a4sx", "a4sx-ipc-proxy"} {
		binPath := filepath.Join(macOSDir, bin)
		if err := os.WriteFile(binPath, sampleBin, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(binPath, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	codesignPath, err := exec.LookPath("codesign")
	if err != nil {
		return appPath, false
	}
	cmd := exec.Command(codesignPath, "--force", "--deep", "--sign", "-", appPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("codesign --force --deep --sign - failed: %v\n%s", err, string(out))
	}
	return appPath, true
}

func verifyCodesignStrict(t *testing.T, appPath string) {
	t.Helper()
	cmd := exec.Command("codesign", "--verify", "--deep", "--strict", "--verbose=2", appPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("codesign --verify failed for %q: %v\n%s", appPath, err, string(out))
	}
}

func TestApplyDesktopDarwinAtomicSwapRealAPFS(t *testing.T) {
	t.Run("real_swap_preserves_permissions_and_adhoc_codesign", func(t *testing.T) {
		sampleBin, err := os.ReadFile("/usr/bin/true")
		if err != nil {
			exe, eerr := os.Executable()
			if eerr != nil {
				t.Fatalf("cannot obtain sample Mach-O binary: %v / %v", err, eerr)
			}
			sampleBin, err = os.ReadFile(exe)
			if err != nil {
				t.Fatalf("read sample binary: %v", err)
			}
		}

		// Build signed v1 at target location.
		appsDir := t.TempDir()
		appPath, signedV1 := buildRealSignedAppBundle(t, appsDir, "0.1.2-beta", sampleBin)
		if signedV1 {
			verifyCodesignStrict(t, appPath)
		}
		v1Info, err := os.Lstat(appPath)
		if err != nil {
			t.Fatal(err)
		}
		v1Ino := v1Info.Sys().(*syscall.Stat_t).Ino

		// Build signed v2 in a separate directory and archive it into a .app.tar.gz.
		buildDir := t.TempDir()
		v2Bundle, signedV2 := buildRealSignedAppBundle(t, buildDir, "0.1.3-beta", sampleBin)
		if signedV2 {
			verifyCodesignStrict(t, v2Bundle)
		}
		tarBytes := tarGzAppBundleDir(t, buildDir, DefaultMacAppDirName)
		tarPath := writeTempArchive(t, "signed-v2.app.tar.gz", tarBytes)

		// Verify ordering: old v1 app MUST still exist in stageDir while post-swap verify runs.
		origVerify := desktopDarwinVerifyBundleFunc
		t.Cleanup(func() { desktopDarwinVerifyBundleFunc = origVerify })
		verifiedOldStillInStage := false
		desktopDarwinVerifyBundleFunc = func(bundlePath, expectedSHA string) error {
			ents, rerr := os.ReadDir(appsDir)
			if rerr != nil {
				return rerr
			}
			for _, e := range ents {
				if strings.HasPrefix(e.Name(), ".a4sx-desktop-stage-") {
					oldPlist, perr := os.ReadFile(filepath.Join(appsDir, e.Name(), DefaultMacAppDirName, "Contents", "Info.plist"))
					if perr == nil && strings.Contains(string(oldPlist), "0.1.2-beta") {
						verifiedOldStillInStage = true
					}
				}
			}
			return origVerify(bundlePath, expectedSHA)
		}

		res, err := ApplyDesktopDarwin(DesktopApplyOptions{
			ArchivePath:    tarPath,
			TargetPath:     appPath,
			ExpectedSHA256: desktopSHA256HexBytes(tarBytes),
			ExpectedSize:   int64(len(tarBytes)),
		})
		if err != nil {
			t.Fatalf("ApplyDesktopDarwin real APFS swap failed: %v", err)
		}
		if !verifiedOldStillInStage {
			t.Fatalf("expected old v1 app to remain in staging dir until post-swap verification completes")
		}

		v2Info, err := os.Lstat(appPath)
		if err != nil {
			t.Fatal(err)
		}
		if v2Info.Sys().(*syscall.Stat_t).Ino == v1Ino {
			t.Fatalf("expected new bundle inode after atomic swap, still got v1 inode %d", v1Ino)
		}
		if v2Info.Mode().Perm() != 0o755 {
			t.Fatalf("bundle dir perm = %o, want 0755", v2Info.Mode().Perm())
		}
		mainInfo, err := os.Lstat(res.RelaunchPath)
		if err != nil {
			t.Fatal(err)
		}
		if mainInfo.Mode().Perm() != 0o755 {
			t.Fatalf("main executable perm = %o, want 0755", mainInfo.Mode().Perm())
		}
		plistRaw, err := os.ReadFile(filepath.Join(appPath, "Contents", "Info.plist"))
		if err != nil || !strings.Contains(string(plistRaw), "0.1.3-beta") {
			t.Fatalf("updated Info.plist missing 0.1.3-beta: err=%v", err)
		}
		if signedV2 {
			verifyCodesignStrict(t, appPath)
		}
		ents, _ := os.ReadDir(appsDir)
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), ".a4sx-desktop-stage-") || strings.Contains(e.Name(), ".old.") {
				t.Fatalf("leftover temp dir after real APFS swap: %s", e.Name())
			}
		}
	})

	t.Run("real_darwin_fallback_on_enotsup_exdev_einval_and_refuse_others", func(t *testing.T) {
		tarBytes := makeValidDarwinAppTarGz(t, "0.3.0-beta")
		tarPath := writeTempArchive(t, "fallback-v3.app.tar.gz", tarBytes)

		for _, tc := range []struct {
			name         string
			errno        unix.Errno
			wantFallback bool
		}{
			{"ENOTSUP", unix.ENOTSUP, true},
			{"EXDEV", unix.EXDEV, true},
			{"EINVAL", unix.EINVAL, true},
			{"EACCES", unix.EACCES, false},
			{"ENOENT", unix.ENOENT, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				appsDir := t.TempDir()
				appPath := filepath.Join(appsDir, DefaultMacAppDirName)
				makeExistingDarwinBundle(t, appPath, "0.1.0")

				origSwap := desktopDarwinSwapFunc
				origRename := desktopRenameFunc
				t.Cleanup(func() {
					desktopDarwinSwapFunc = origSwap
					desktopRenameFunc = origRename
				})
				renameCalls := 0
				desktopDarwinSwapFunc = func(_, _ string) error { return tc.errno }
				desktopRenameFunc = func(oldpath, newpath string) error {
					renameCalls++
					return origRename(oldpath, newpath)
				}

				_, err := ApplyDesktopDarwin(DesktopApplyOptions{
					ArchivePath:    tarPath,
					TargetPath:     appPath,
					ExpectedSHA256: desktopSHA256HexBytes(tarBytes),
					ExpectedSize:   int64(len(tarBytes)),
				})
				if tc.wantFallback {
					if err != nil {
						t.Fatalf("%s: expected fallback success, got %v", tc.name, err)
					}
					if renameCalls != 2 {
						t.Fatalf("%s: renameCalls = %d, want 2", tc.name, renameCalls)
					}
					got, rerr := os.ReadFile(filepath.Join(appPath, "Contents", "MacOS", DefaultMacExecutable))
					if rerr != nil || string(got) != "mac-mesh-0.3.0-beta" {
						t.Fatalf("%s: fallback did not install new binary: (%q, %v)", tc.name, string(got), rerr)
					}
				} else {
					if !errors.Is(err, ErrDesktopSwapFailed) {
						t.Fatalf("%s: expected ErrDesktopSwapFailed, got %v", tc.name, err)
					}
					if renameCalls != 0 {
						t.Fatalf("%s: expected 0 fallback renames, got %d", tc.name, renameCalls)
					}
					got, rerr := os.ReadFile(filepath.Join(appPath, "Contents", "MacOS", DefaultMacExecutable))
					if rerr != nil || string(got) != "old-a4sx-mesh-0.1.0" {
						t.Fatalf("%s: original bundle modified: (%q, %v)", tc.name, string(got), rerr)
					}
				}
			})
		}
	})

	t.Run("real_apfs_post_swap_check_failure_rolls_back_atomically", func(t *testing.T) {
		appsDir := t.TempDir()
		appPath := filepath.Join(appsDir, DefaultMacAppDirName)
		makeExistingDarwinBundle(t, appPath, "0.1.2")
		origStat, err := os.Lstat(appPath)
		if err != nil {
			t.Fatal(err)
		}
		origIno := origStat.Sys().(*syscall.Stat_t).Ino

		tarBytes := makeValidDarwinAppTarGz(t, "0.1.3-beta")
		tarPath := writeTempArchive(t, "rollback-v2.app.tar.gz", tarBytes)

		origVerify := desktopDarwinVerifyBundleFunc
		t.Cleanup(func() { desktopDarwinVerifyBundleFunc = origVerify })
		desktopDarwinVerifyBundleFunc = func(bundlePath, _ string) error {
			// Confirm the real APFS RENAME_SWAP actually swapped the new bundle into place first.
			got, rerr := os.ReadFile(filepath.Join(bundlePath, "Contents", "MacOS", DefaultMacExecutable))
			if rerr != nil || string(got) != "mac-mesh-0.1.3-beta" {
				t.Errorf("expected new bundle in place before rollback, got (%q, %v)", string(got), rerr)
			}
			return errors.New("forced_post_swap_verify_failure")
		}

		_, err = ApplyDesktopDarwin(DesktopApplyOptions{
			ArchivePath:    tarPath,
			TargetPath:     appPath,
			ExpectedSHA256: desktopSHA256HexBytes(tarBytes),
			ExpectedSize:   int64(len(tarBytes)),
		})
		if !errors.Is(err, ErrDesktopSwapFailed) {
			t.Fatalf("want ErrDesktopSwapFailed, got %v", err)
		}

		restoredStat, err := os.Lstat(appPath)
		if err != nil {
			t.Fatal(err)
		}
		if restoredStat.Sys().(*syscall.Stat_t).Ino != origIno {
			t.Fatalf("rollback inode = %d, want original inode %d", restoredStat.Sys().(*syscall.Stat_t).Ino, origIno)
		}
		gotOld, err := os.ReadFile(filepath.Join(appPath, "Contents", "MacOS", DefaultMacExecutable))
		if err != nil || string(gotOld) != "old-a4sx-mesh-0.1.2" {
			t.Fatalf("restored binary = (%q, %v), want old-a4sx-mesh-0.1.2", string(gotOld), err)
		}
		ents, _ := os.ReadDir(appsDir)
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), ".a4sx-desktop-stage-") {
				t.Fatalf("stage dir left behind after rollback: %s", e.Name())
			}
		}
	})

	t.Run("real_apfs_zero_missing_app_window_under_concurrent_polling", func(t *testing.T) {
		appsDir := t.TempDir()
		appPath := filepath.Join(appsDir, DefaultMacAppDirName)
		makeExistingDarwinBundle(t, appPath, "0.1.0")

		tarA := makeValidDarwinAppTarGz(t, "0.1.1-a")
		tarAPath := writeTempArchive(t, "swap-a.app.tar.gz", tarA)
		optsA := DesktopApplyOptions{
			ArchivePath:    tarAPath,
			TargetPath:     appPath,
			ExpectedSHA256: desktopSHA256HexBytes(tarA),
			ExpectedSize:   int64(len(tarA)),
		}
		tarB := makeValidDarwinAppTarGz(t, "0.1.2-b")
		tarBPath := writeTempArchive(t, "swap-b.app.tar.gz", tarB)
		optsB := DesktopApplyOptions{
			ArchivePath:    tarBPath,
			TargetPath:     appPath,
			ExpectedSHA256: desktopSHA256HexBytes(tarB),
			ExpectedSize:   int64(len(tarB)),
		}

		var stop atomic.Bool
		var polls atomic.Int64
		var enoentCount atomic.Int64
		var otherErrCount atomic.Int64
		var nonDirCount atomic.Int64

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				fi, err := os.Lstat(appPath)
				polls.Add(1)
				if err != nil {
					if os.IsNotExist(err) {
						enoentCount.Add(1)
					} else {
						otherErrCount.Add(1)
					}
					continue
				}
				if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
					nonDirCount.Add(1)
				}
			}
		}()

		const iterations = 20
		for i := 0; i < iterations; i++ {
			opts := optsA
			if i%2 == 1 {
				opts = optsB
			}
			if _, err := ApplyDesktopDarwin(opts); err != nil {
				stop.Store(true)
				wg.Wait()
				t.Fatalf("swap iteration %d failed: %v", i, err)
			}
		}

		stop.Store(true)
		wg.Wait()

		t.Logf("concurrent APFS polls=%d enoent=%d otherErr=%d nonDir=%d across %d atomic swaps",
			polls.Load(), enoentCount.Load(), otherErrCount.Load(), nonDirCount.Load(), iterations)
		if polls.Load() == 0 {
			t.Fatalf("poller never executed")
		}
		if enoentCount.Load() != 0 {
			t.Fatalf("observed %d ENOENT missing-app windows during atomic RENAME_SWAP", enoentCount.Load())
		}
		if otherErrCount.Load() != 0 || nonDirCount.Load() != 0 {
			t.Fatalf("unexpected stat anomalies: otherErr=%d nonDir=%d", otherErrCount.Load(), nonDirCount.Load())
		}
	})
}
