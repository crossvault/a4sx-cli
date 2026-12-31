package install

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

func testSHA256Bytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func make4BinaryLinuxTarGz(t *testing.T, tag string) ([]byte, map[string][]byte) {
	t.Helper()
	files := map[string][]byte{
		"a4sx-mesh":      []byte("linux-mesh-" + tag),
		"a4sx":           []byte("linux-cli-" + tag),
		"a4sx-ipc-proxy": []byte("linux-proxy-" + tag),
		"a4sx-watchdog":  []byte("linux-watchdog-" + tag),
	}
	entries := make([]testTarEntry, 0, len(files))
	for name, data := range files {
		entries = append(entries, testTarEntry{name: name, data: data, mode: 0o755})
	}
	return buildTestTarGzBytes(t, entries), files
}

func make4BinaryWindowsZip(t *testing.T, tag string) ([]byte, map[string][]byte) {
	t.Helper()
	files := map[string][]byte{
		"a4sx-mesh.exe":      []byte("win-mesh-" + tag),
		"a4sx.exe":           []byte("win-cli-" + tag),
		"a4sx-ipc-proxy.exe": []byte("win-proxy-" + tag),
		"a4sx-watchdog.exe":  []byte("win-watchdog-" + tag),
	}
	entries := make([]testZipEntry, 0, len(files))
	for name, data := range files {
		entries = append(entries, testZipEntry{name: name, data: data, mode: 0o755})
	}
	return buildTestZipBytes(t, entries), files
}

func make4BinaryDarwinAppTarGz(t *testing.T, ver, tag string) ([]byte, map[string][]byte) {
	t.Helper()
	plist := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>a4sx-mesh</string>
  <key>CFBundleShortVersionString</key><string>` + ver + `</string>
</dict></plist>`)
	files := map[string][]byte{
		"Contents/Info.plist":           plist,
		"Contents/MacOS/a4sx-mesh":      []byte("mac-mesh-" + tag),
		"Contents/MacOS/a4sx":           []byte("mac-cli-" + tag),
		"Contents/MacOS/a4sx-ipc-proxy": []byte("mac-proxy-" + tag),
		"Contents/MacOS/a4sx-watchdog":  []byte("mac-watchdog-" + tag),
	}
	entries := []testTarEntry{
		{name: DefaultMacAppDirName + "/", typeflag: tar.TypeDir, mode: 0o755},
		{name: DefaultMacAppDirName + "/Contents/", typeflag: tar.TypeDir, mode: 0o755},
		{name: DefaultMacAppDirName + "/Contents/MacOS/", typeflag: tar.TypeDir, mode: 0o755},
		{name: DefaultMacAppDirName + "/Contents/Info.plist", data: plist, mode: 0o644},
		{name: DefaultMacAppDirName + "/Contents/MacOS/a4sx-mesh", data: files["Contents/MacOS/a4sx-mesh"], mode: 0o755},
		{name: DefaultMacAppDirName + "/Contents/MacOS/a4sx", data: files["Contents/MacOS/a4sx"], mode: 0o755},
		{name: DefaultMacAppDirName + "/Contents/MacOS/a4sx-ipc-proxy", data: files["Contents/MacOS/a4sx-ipc-proxy"], mode: 0o755},
		{name: DefaultMacAppDirName + "/Contents/MacOS/a4sx-watchdog", data: files["Contents/MacOS/a4sx-watchdog"], mode: 0o755},
	}
	return buildTestTarGzBytes(t, entries), files
}

func seed4BinFiles(t *testing.T, dir string, files map[string][]byte, appVersion string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("MkdirAll(%s): %v", dir, err)
	}
	for rel, data := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("MkdirAll parent: %v", err)
		}
		if err := os.WriteFile(full, data, 0o755); err != nil {
			t.Fatalf("WriteFile(%s): %v", full, err)
		}
	}
	if appVersion != "" {
		di := &DesktopInstall{
			V:          DesktopInstallVersion,
			CLIVersion: "1.0.2",
			AppVersion: appVersion,
		}
		if err := WriteDesktopInstall(filepath.Join(dir, DesktopInstallFileName), di); err != nil {
			t.Fatalf("WriteDesktopInstall: %v", err)
		}
	}
}

func setupIsolatedJournalState(t *testing.T, enable bool) (stateRoot, v1Path, v2Path string) {
	t.Helper()
	stateRoot = filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(stateRoot, 0o700); err != nil {
		t.Fatalf("MkdirAll stateRoot: %v", err)
	}
	t.Setenv("A4SX_STATE_DIR", "")
	t.Setenv("XDG_STATE_HOME", stateRoot)
	t.Setenv("LOCALAPPDATA", stateRoot)
	if enable {
		t.Setenv(RollbackJournalEnv, "1")
	} else {
		t.Setenv(RollbackJournalEnv, "")
	}
	v1Path = resolveDesktopJournalPath()
	v2Path = updatejournal.V2Path(v1Path)
	return stateRoot, v1Path, v2Path
}

func listPrevBackups(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	var out []string
	for _, e := range ents {
		if desktopPrevSuffixRE.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestResolveDesktopJournalPathEnvPrecedence(t *testing.T) {
	base := t.TempDir()
	xdg := filepath.Join(base, "xdg")
	a4sxDir := filepath.Join(base, "a4sx-state")

	t.Setenv("A4SX_STATE_DIR", "")
	t.Setenv("XDG_STATE_HOME", xdg)
	t.Setenv("LOCALAPPDATA", xdg)
	wantXDG := filepath.Join(xdg, "a4sx", "orchestrator", "update-state.json")
	if got := ResolveDesktopJournalPath(); got != wantXDG {
		t.Fatalf("ResolveDesktopJournalPath() with XDG_STATE_HOME = %q, want %q", got, wantXDG)
	}

	t.Setenv("A4SX_STATE_DIR", a4sxDir)
	wantA4sx := filepath.Join(a4sxDir, "a4sx", "orchestrator", "update-state.json")
	if got := ResolveDesktopJournalPath(); got != wantA4sx {
		t.Fatalf("ResolveDesktopJournalPath() with A4SX_STATE_DIR = %q, want %q", got, wantA4sx)
	}
}

func TestApplyDesktopJournalSwitchOffLeavesNoJournalOrBackups(t *testing.T) {
	_, v1Path, v2Path := setupIsolatedJournalState(t, false)
	if RollbackJournalEnabled() {
		t.Fatal("expected RollbackJournalEnabled() == false when env unset")
	}

	root := t.TempDir()
	installDir := filepath.Join(root, "install")
	_, v1Files := make4BinaryLinuxTarGz(t, "v015")
	seed4BinFiles(t, installDir, v1Files, "0.1.5")

	archiveBytes, v2Files := make4BinaryLinuxTarGz(t, "v016")
	archivePath := filepath.Join(root, "a4sx-desktop-0.1.6-good.tar.gz")
	if err := os.WriteFile(archivePath, archiveBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := applyDesktopLinuxTarGzCore(DesktopApplyOptions{
		ArchivePath:    archivePath,
		ExpectedSHA256: testSHA256Bytes(archiveBytes),
		ExpectedSize:   int64(len(archiveBytes)),
	}, filepath.Join(installDir, "a4sx-mesh"))
	if err != nil {
		t.Fatalf("applyDesktopLinuxTarGzCore(switch off): %v", err)
	}
	if len(res.BackupPaths) != 0 {
		t.Fatalf("expected no retained backups when switch is off, got %v", res.BackupPaths)
	}
	if prev := listPrevBackups(t, installDir); len(prev) != 0 {
		t.Fatalf("expected zero .prev.* files when switch is off, got %v", prev)
	}
	if _, err := os.Lstat(v1Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no v1 journal written when switch is off, stat err=%v", err)
	}
	if _, err := os.Lstat(v2Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no v2 journal written when switch is off, stat err=%v", err)
	}
	for name, want := range v2Files {
		got, err := os.ReadFile(filepath.Join(installDir, name))
		if err != nil || string(got) != string(want) {
			t.Fatalf("live %s = %q (err=%v), want %q", name, string(got), err, string(want))
		}
	}
}

func TestApplyDesktopJournalOnLinux4BinArmsRetainsCleansAndRollsBack(t *testing.T) {
	_, v1Path, v2Path := setupIsolatedJournalState(t, true)
	if !RollbackJournalEnabled() {
		t.Fatal("expected RollbackJournalEnabled() == true when A4SX_ROLLBACK_JOURNAL=1")
	}

	root := t.TempDir()
	installDir := filepath.Join(root, "install")
	_, v1Files := make4BinaryLinuxTarGz(t, "v015")
	seed4BinFiles(t, installDir, v1Files, "0.1.5")

	archiveBytes, v2Files := make4BinaryLinuxTarGz(t, "v016")
	archivePath := filepath.Join(root, "a4sx-desktop-0.1.6-crash.tar.gz")
	if err := os.WriteFile(archivePath, archiveBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := applyDesktopLinuxTarGzCore(DesktopApplyOptions{
		ArchivePath:    archivePath,
		ExpectedSHA256: testSHA256Bytes(archiveBytes),
		ExpectedSize:   int64(len(archiveBytes)),
	}, filepath.Join(installDir, "a4sx-mesh"))
	if err != nil {
		t.Fatalf("applyDesktopLinuxTarGzCore(switch on): %v", err)
	}
	if len(res.BackupPaths) != 4 {
		t.Fatalf("expected 4 retained BackupPaths, got %v", res.BackupPaths)
	}

	// Verify both v2 and lockstep v1 journals are armed in pending_verify.
	j2, err := updatejournal.Load(v1Path)
	if err != nil {
		t.Fatalf("updatejournal.Load: %v", err)
	}
	if j2.State != updatejournal.StatePendingVerify || j2.Kind != updatejournal.KindDesktopFiles {
		t.Fatalf("unexpected v2 state/kind: %+v", j2)
	}
	if j2.PrevVersion != "0.1.5" || j2.TargetVersion != "0.1.6" {
		t.Fatalf("unexpected v2 versions: prev=%q target=%q", j2.PrevVersion, j2.TargetVersion)
	}
	if len(j2.Files) != 4 {
		t.Fatalf("expected 4 tracked files in v2 journal, got %d", len(j2.Files))
	}
	if j2.Files[0].RelPath != "a4sx-mesh" {
		t.Fatalf("expected primary executable a4sx-mesh at Files[0], got %q", j2.Files[0].RelPath)
	}

	v1Raw, err := os.ReadFile(v1Path)
	if err != nil {
		t.Fatalf("read v1 journal: %v", err)
	}
	var v1Doc updatejournal.JournalV1
	if err := json.Unmarshal(v1Raw, &v1Doc); err != nil {
		t.Fatalf("unmarshal v1 journal: %v", err)
	}
	if v1Doc.State != string(updatejournal.StatePendingVerify) || v1Doc.TargetVersion != "0.1.6" || v1Doc.PrevVersion != "0.1.5" {
		t.Fatalf("unexpected lockstep v1 journal: %+v", v1Doc)
	}
	if _, err := os.Stat(v2Path); err != nil {
		t.Fatalf("expected v2 journal file at %s: %v", v2Path, err)
	}

	// Verify all 4 live files match TargetSHA256 and all 4 .prev.<16-hex> backups match PrevSHA256.
	prevBackups := listPrevBackups(t, installDir)
	if len(prevBackups) != 4 {
		t.Fatalf("expected 4 .prev.<16-hex> backups on disk, got %v", prevBackups)
	}
	for _, entry := range j2.Files {
		gotLive, err := updatejournal.HashFileNoFollow(filepath.Join(installDir, entry.RelPath))
		if err != nil || gotLive != entry.TargetSHA256 || gotLive != testSHA256Bytes(v2Files[entry.RelPath]) {
			t.Fatalf("live %s hash=%q want=%q (err=%v)", entry.RelPath, gotLive, entry.TargetSHA256, err)
		}
		gotPrev, err := updatejournal.HashFileNoFollow(filepath.Join(installDir, entry.PrevRelPath))
		if err != nil || gotPrev != entry.PrevSHA256 || gotPrev != testSHA256Bytes(v1Files[entry.RelPath]) {
			t.Fatalf("prev %s hash=%q want=%q (err=%v)", entry.PrevRelPath, gotPrev, entry.PrevSHA256, err)
		}
	}

	// CleanupDesktopOldFiles MUST leave all 4 .prev.<16-hex> backups untouched while pending_verify!
	if err := CleanupDesktopOldFiles(installDir); err != nil {
		t.Fatalf("CleanupDesktopOldFiles while pending: %v", err)
	}
	if got := listPrevBackups(t, installDir); len(got) != 4 {
		t.Fatalf("CleanupDesktopOldFiles deleted backups while pending_verify! remaining=%v", got)
	}

	// End-to-end ExecuteRollback restores all 4 binaries byte-for-byte to vN (0.1.5).
	rbJournal, err := updatejournal.ExecuteRollback(v1Path, "crash_on_start")
	if err != nil {
		t.Fatalf("ExecuteRollback: %v", err)
	}
	if rbJournal.State != updatejournal.StateRolledBack || !rbJournal.HasBadVersion("0.1.6") {
		t.Fatalf("unexpected post-rollback journal: %+v", rbJournal)
	}
	for name, want := range v1Files {
		got, err := os.ReadFile(filepath.Join(installDir, name))
		if err != nil || string(got) != string(want) {
			t.Fatalf("restored %s = %q (err=%v), want %q", name, string(got), err, string(want))
		}
	}

	// Test ConfirmHealthy commit -> CleanupDesktopOldFiles deletes all 4 .prev.<16-hex> backups.
	v2FilesRetry, _ := make4BinaryLinuxTarGz(t, "v017")
	archivePath2 := filepath.Join(root, "a4sx-desktop-0.1.7-good.tar.gz")
	if err := os.WriteFile(archivePath2, v2FilesRetry, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := applyDesktopLinuxTarGzCore(DesktopApplyOptions{
		ArchivePath:    archivePath2,
		ExpectedSHA256: testSHA256Bytes(v2FilesRetry),
		ExpectedSize:   int64(len(v2FilesRetry)),
	}, filepath.Join(installDir, "a4sx-mesh")); err != nil {
		t.Fatalf("second apply (0.1.7): %v", err)
	}
	if got := listPrevBackups(t, installDir); len(got) != 4 {
		t.Fatalf("expected 4 .prev.* backups after 0.1.7 apply, got %v", got)
	}
	committed, _, err := updatejournal.ConfirmHealthy(v1Path, 15*time.Second, 10*time.Second)
	if err != nil || !committed {
		t.Fatalf("ConfirmHealthy = (%v, %v), want (true, nil)", committed, err)
	}
	if err := CleanupDesktopOldFiles(installDir); err != nil {
		t.Fatalf("CleanupDesktopOldFiles after commit: %v", err)
	}
	if got := listPrevBackups(t, installDir); len(got) != 0 {
		t.Fatalf("expected 0 .prev.* backups after commit+cleanup, got %v", got)
	}
}

func TestApplyDesktopJournalWindowsZip4BinAndRollback(t *testing.T) {
	_, v1Path, _ := setupIsolatedJournalState(t, true)

	root := t.TempDir()
	installDir := filepath.Join(root, "install")
	_, v1Files := make4BinaryWindowsZip(t, "v015")
	seed4BinFiles(t, installDir, v1Files, "0.1.5")

	archiveBytes, v2Files := make4BinaryWindowsZip(t, "v016")
	archivePath := filepath.Join(root, "a4sx-desktop-0.1.6-crash.zip")
	if err := os.WriteFile(archivePath, archiveBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := applyDesktopWindowsZipCore(DesktopApplyOptions{
		ArchivePath:    archivePath,
		ExpectedSHA256: testSHA256Bytes(archiveBytes),
		ExpectedSize:   int64(len(archiveBytes)),
	}, installDir)
	if err != nil {
		t.Fatalf("applyDesktopWindowsZipCore: %v", err)
	}
	if len(res.BackupPaths) != 4 {
		t.Fatalf("expected 4 retained Windows BackupPaths, got %v", res.BackupPaths)
	}

	j2, err := updatejournal.Load(v1Path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if j2.State != updatejournal.StatePendingVerify || j2.Kind != updatejournal.KindDesktopFiles || len(j2.Files) != 4 {
		t.Fatalf("unexpected Windows journal: %+v", j2)
	}
	if j2.Files[0].RelPath != "a4sx-mesh.exe" {
		t.Fatalf("expected a4sx-mesh.exe first, got %q", j2.Files[0].RelPath)
	}
	for name, want := range v2Files {
		got, err := os.ReadFile(filepath.Join(installDir, name))
		if err != nil || string(got) != string(want) {
			t.Fatalf("live %s = %q (err=%v), want %q", name, string(got), err, string(want))
		}
	}

	// ExecuteRollback restores all 4 Windows binaries byte-for-byte.
	if _, err := updatejournal.ExecuteRollback(v1Path, "win_crash"); err != nil {
		t.Fatalf("ExecuteRollback(windows): %v", err)
	}
	for name, want := range v1Files {
		got, err := os.ReadFile(filepath.Join(installDir, name))
		if err != nil || string(got) != string(want) {
			t.Fatalf("restored %s = %q (err=%v), want %q", name, string(got), err, string(want))
		}
	}
}

func TestApplyDesktopJournalDarwinBundleBothSwapPathsAndRollback(t *testing.T) {
	for _, useAtomicSwap := range []bool{false, true} {
		name := "fallback_rename_aside"
		if useAtomicSwap {
			name = "atomic_rename_swap"
		}
		t.Run(name, func(t *testing.T) {
			_, v1Path, _ := setupIsolatedJournalState(t, true)

			origSwap := desktopDarwinSwapFunc
			origVerify := desktopDarwinVerifyBundleFunc
			defer func() {
				desktopDarwinSwapFunc = origSwap
				desktopDarwinVerifyBundleFunc = origVerify
			}()
			if useAtomicSwap {
				desktopDarwinSwapFunc = func(stagedApp, currentApp string) error {
					tmp := currentApp + ".testswap"
					if err := os.Rename(currentApp, tmp); err != nil {
						return err
					}
					if err := os.Rename(stagedApp, currentApp); err != nil {
						_ = os.Rename(tmp, currentApp)
						return err
					}
					return os.Rename(tmp, stagedApp)
				}
				desktopDarwinVerifyBundleFunc = verifyDarwinBundlePostSwap
			}

			root := t.TempDir()
			appsDir := filepath.Join(root, "Applications")
			appPath := filepath.Join(appsDir, DefaultMacAppDirName)
			_, v1Files := make4BinaryDarwinAppTarGz(t, "0.1.5", "v015")
			seed4BinFiles(t, appPath, v1Files, "")

			archiveBytes, v2Files := make4BinaryDarwinAppTarGz(t, "0.1.6", "v016")
			archivePath := filepath.Join(root, "a4sx-desktop-0.1.6-crash.app.tar.gz")
			if err := os.WriteFile(archivePath, archiveBytes, 0o600); err != nil {
				t.Fatal(err)
			}

			res, err := applyDesktopDarwinBundleCore(DesktopApplyOptions{
				ArchivePath:    archivePath,
				ExpectedSHA256: testSHA256Bytes(archiveBytes),
				ExpectedSize:   int64(len(archiveBytes)),
			}, appPath)
			if err != nil {
				t.Fatalf("applyDesktopDarwinBundleCore(%s): %v", name, err)
			}
			if len(res.BackupPaths) != 1 || !desktopPrevSuffixRE.MatchString(filepath.Base(res.BackupPaths[0])) {
				t.Fatalf("expected 1 retained .prev.<16-hex> bundle backup, got %v", res.BackupPaths)
			}

			j2, err := updatejournal.Load(v1Path)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if j2.State != updatejournal.StatePendingVerify || j2.Kind != updatejournal.KindDesktopBundle {
				t.Fatalf("unexpected macOS journal: %+v", j2)
			}
			if j2.PrevVersion != "0.1.5" || j2.TargetVersion != "0.1.6" {
				t.Fatalf("unexpected macOS versions: prev=%q target=%q", j2.PrevVersion, j2.TargetVersion)
			}
			if j2.TargetBundle != DefaultMacAppDirName || !desktopPrevSuffixRE.MatchString(j2.PrevBundle) {
				t.Fatalf("unexpected bundle names: target=%q prev=%q", j2.TargetBundle, j2.PrevBundle)
			}
			for rel, want := range v2Files {
				got, err := os.ReadFile(filepath.Join(appPath, filepath.FromSlash(rel)))
				if err != nil || string(got) != string(want) {
					t.Fatalf("live %s = %q (err=%v), want %q", rel, string(got), err, string(want))
				}
			}

			// CleanupDesktopOldFiles must preserve the .app.prev.<16-hex> backup while pending_verify.
			if err := CleanupDesktopOldFiles(appsDir); err != nil {
				t.Fatalf("CleanupDesktopOldFiles: %v", err)
			}
			if _, err := os.Stat(res.BackupPaths[0]); err != nil {
				t.Fatalf("expected macOS prev bundle preserved while pending: %v", err)
			}

			// ExecuteRollback restores the entire .app bundle byte-for-byte.
			if _, err := updatejournal.ExecuteRollback(v1Path, "mac_crash"); err != nil {
				t.Fatalf("ExecuteRollback(darwin): %v", err)
			}
			for rel, want := range v1Files {
				got, err := os.ReadFile(filepath.Join(appPath, filepath.FromSlash(rel)))
				if err != nil || string(got) != string(want) {
					t.Fatalf("restored %s = %q (err=%v), want %q", rel, string(got), err, string(want))
				}
			}
		})
	}
}

func TestApplyDesktopJournalBeginPendingFailureAbortsBeforeAnyMutation(t *testing.T) {
	t.Run("already_pending_verify", func(t *testing.T) {
		_, v1Path, _ := setupIsolatedJournalState(t, true)

		root := t.TempDir()
		installDir := filepath.Join(root, "install")
		_, v1Files := make4BinaryLinuxTarGz(t, "v015")
		seed4BinFiles(t, installDir, v1Files, "0.1.5")

		// Pre-arm a pending_verify journal so BeginPendingSet fails with ErrPendingUpdate.
		hPrev := testSHA256Bytes(v1Files["a4sx-mesh"])
		hTgt := testSHA256Bytes([]byte("other"))
		if _, err := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
			JournalPath:   v1Path,
			Kind:          updatejournal.KindDesktopFiles,
			InstallDir:    installDir,
			TargetVersion: "0.1.9",
			PrevVersion:   "0.1.5",
			Files: []updatejournal.FileEntry{{
				RelPath:      "a4sx-mesh",
				PrevRelPath:  "a4sx-mesh.prev.0123456789abcdef",
				PrevSHA256:   hPrev,
				TargetSHA256: hTgt,
			}},
		}); err != nil {
			t.Fatalf("pre-arm BeginPendingSet: %v", err)
		}

		archiveBytes, _ := make4BinaryLinuxTarGz(t, "v016")
		archivePath := filepath.Join(root, "a4sx-desktop-0.1.6-good.tar.gz")
		if err := os.WriteFile(archivePath, archiveBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		_, err := applyDesktopLinuxTarGzCore(DesktopApplyOptions{
			ArchivePath:    archivePath,
			ExpectedSHA256: testSHA256Bytes(archiveBytes),
			ExpectedSize:   int64(len(archiveBytes)),
		}, filepath.Join(installDir, "a4sx-mesh"))
		if !errors.Is(err, updatejournal.ErrPendingUpdate) {
			t.Fatalf("expected ErrPendingUpdate, got %v", err)
		}

		// Zero live file mutations and zero .prev.* backups created.
		for name, want := range v1Files {
			got, rerr := os.ReadFile(filepath.Join(installDir, name))
			if rerr != nil || string(got) != string(want) {
				t.Fatalf("live %s mutated despite BeginPendingSet failure: got=%q want=%q", name, string(got), string(want))
			}
		}
		if prev := listPrevBackups(t, installDir); len(prev) != 0 {
			t.Fatalf("expected 0 .prev.* files on BeginPendingSet failure, got %v", prev)
		}
	})

	if runtime.GOOS != "windows" {
		t.Run("unsafe_world_writable_install_dir", func(t *testing.T) {
			setupIsolatedJournalState(t, true)
			root := t.TempDir()
			installDir := filepath.Join(root, "install-unsafe")
			_, v1Files := make4BinaryLinuxTarGz(t, "v015")
			seed4BinFiles(t, installDir, v1Files, "0.1.5")
			if err := os.Chmod(installDir, 0o777); err != nil {
				t.Fatalf("Chmod 0777: %v", err)
			}
			defer func() { _ = os.Chmod(installDir, 0o700) }()

			archiveBytes, _ := make4BinaryLinuxTarGz(t, "v016")
			archivePath := filepath.Join(root, "a4sx-desktop-0.1.6-good.tar.gz")
			if err := os.WriteFile(archivePath, archiveBytes, 0o600); err != nil {
				t.Fatal(err)
			}

			_, err := applyDesktopLinuxTarGzCore(DesktopApplyOptions{
				ArchivePath:    archivePath,
				ExpectedSHA256: testSHA256Bytes(archiveBytes),
				ExpectedSize:   int64(len(archiveBytes)),
			}, filepath.Join(installDir, "a4sx-mesh"))
			if !errors.Is(err, updatejournal.ErrUnsafeDir) {
				t.Fatalf("expected ErrUnsafeDir on 0777 install dir, got %v", err)
			}
			for name, want := range v1Files {
				got, rerr := os.ReadFile(filepath.Join(installDir, name))
				if rerr != nil || string(got) != string(want) {
					t.Fatalf("live %s mutated despite ErrUnsafeDir: got=%q want=%q", name, string(got), string(want))
				}
			}
		})
	}
}

func TestApplyDesktopJournalMidSwapFailureRollsBackAndAbortsPending(t *testing.T) {
	t.Run("linux_mid_swap_rename_failure", func(t *testing.T) {
		_, v1Path, _ := setupIsolatedJournalState(t, true)

		root := t.TempDir()
		installDir := filepath.Join(root, "install")
		_, v1Files := make4BinaryLinuxTarGz(t, "v015")
		seed4BinFiles(t, installDir, v1Files, "0.1.5")

		archiveBytes, _ := make4BinaryLinuxTarGz(t, "v016")
		archivePath := filepath.Join(root, "a4sx-desktop-0.1.6-good.tar.gz")
		if err := os.WriteFile(archivePath, archiveBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		origRename := desktopRenameFunc
		defer func() { desktopRenameFunc = origRename }()
		failedOnce := false
		desktopRenameFunc = func(oldpath, newpath string) error {
			if !failedOnce && strings.HasSuffix(newpath, string(filepath.Separator)+"a4sx-mesh") {
				failedOnce = true
				return errors.New("simulated_mid_swap_io_error")
			}
			return origRename(oldpath, newpath)
		}

		_, err := applyDesktopLinuxTarGzCore(DesktopApplyOptions{
			ArchivePath:    archivePath,
			ExpectedSHA256: testSHA256Bytes(archiveBytes),
			ExpectedSize:   int64(len(archiveBytes)),
		}, filepath.Join(installDir, "a4sx-mesh"))
		if !errors.Is(err, ErrDesktopSwapFailed) {
			t.Fatalf("expected ErrDesktopSwapFailed, got %v", err)
		}

		// Live files must be restored byte-for-byte to v0.1.5.
		for name, want := range v1Files {
			got, rerr := os.ReadFile(filepath.Join(installDir, name))
			if rerr != nil || string(got) != string(want) {
				t.Fatalf("after mid-swap failure live %s = %q (err=%v), want %q", name, string(got), rerr, string(want))
			}
		}

		// Journal must have been aborted back to idle WITHOUT denylisting 0.1.6!
		j2, err := updatejournal.Load(v1Path)
		if err != nil {
			t.Fatalf("Load after abort: %v", err)
		}
		if j2.State != updatejournal.StateIdle {
			t.Fatalf("expected StateIdle after mid-swap AbortPending, got %q", j2.State)
		}
		if j2.HasBadVersion("0.1.6") {
			t.Fatalf("AbortPending must NOT add 0.1.6 to bad_versions: %+v", j2.BadVersions)
		}
	})

	t.Run("windows_mid_swap_rename_failure", func(t *testing.T) {
		_, v1Path, _ := setupIsolatedJournalState(t, true)

		root := t.TempDir()
		installDir := filepath.Join(root, "install")
		_, v1Files := make4BinaryWindowsZip(t, "v015")
		seed4BinFiles(t, installDir, v1Files, "0.1.5")

		archiveBytes, _ := make4BinaryWindowsZip(t, "v016")
		archivePath := filepath.Join(root, "a4sx-desktop-0.1.6-good.zip")
		if err := os.WriteFile(archivePath, archiveBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		origRename := desktopRenameFunc
		defer func() { desktopRenameFunc = origRename }()
		failedOnce := false
		desktopRenameFunc = func(oldpath, newpath string) error {
			if !failedOnce && strings.HasSuffix(newpath, string(filepath.Separator)+"a4sx-watchdog.exe") {
				failedOnce = true
				return errors.New("simulated_win_swap_io_error")
			}
			return origRename(oldpath, newpath)
		}

		_, err := applyDesktopWindowsZipCore(DesktopApplyOptions{
			ArchivePath:    archivePath,
			ExpectedSHA256: testSHA256Bytes(archiveBytes),
			ExpectedSize:   int64(len(archiveBytes)),
		}, installDir)
		if !errors.Is(err, ErrDesktopSwapFailed) {
			t.Fatalf("expected ErrDesktopSwapFailed, got %v", err)
		}

		for name, want := range v1Files {
			got, rerr := os.ReadFile(filepath.Join(installDir, name))
			if rerr != nil || string(got) != string(want) {
				t.Fatalf("after win mid-swap failure live %s = %q (err=%v), want %q", name, string(got), rerr, string(want))
			}
		}

		j2, err := updatejournal.Load(v1Path)
		if err != nil {
			t.Fatalf("Load after win abort: %v", err)
		}
		if j2.State != updatejournal.StateIdle || j2.HasBadVersion("0.1.6") {
			t.Fatalf("expected StateIdle without denylist after win abort, got %+v", j2)
		}
	})
}

func TestCleanupDesktopOldFilesFailsClosedOnCorruptJournal(t *testing.T) {
	_, v1Path, v2Path := setupIsolatedJournalState(t, true)
	if err := os.MkdirAll(filepath.Dir(v1Path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v2Path, []byte("{corrupt json"), 0o600); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	prevBackup := filepath.Join(dir, "a4sx-mesh.prev.0123456789abcdef")
	if err := os.WriteFile(prevBackup, []byte("keep-me"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := CleanupDesktopOldFiles(dir); err == nil {
		t.Fatal("expected CleanupDesktopOldFiles to fail closed on corrupt journal")
	}
	if _, err := os.Stat(prevBackup); err != nil {
		t.Fatalf("expected .prev backup preserved on corrupt journal: %v", err)
	}
}

func TestT4Boundary1ArchivePrereleaseVersionInference(t *testing.T) {
	cases := []struct {
		archive string
		want    string
	}{
		{"a4sx-mesh-0.1.6-beta-windows-amd64.zip", "0.1.6-beta"},
		{"a4sx-mesh-0.1.6-beta.2-linux-amd64.tar.gz", "0.1.6-beta.2"},
		{"a4sx-mesh-v0.1.6-rc.1-darwin-arm64.app.tar.gz", "0.1.6-rc.1"},
		{"a4sx-mesh-0.1.6-windows-amd64.zip", "0.1.6"},
		{"a4sx-mesh-v0.1.6-linux-amd64.tar.gz", "0.1.6"},
	}
	for _, tc := range cases {
		got := resolveDesktopTargetVersion(DesktopApplyOptions{ArchivePath: tc.archive}, "")
		if got != tc.want {
			t.Errorf("resolveDesktopTargetVersion(%q) = %q, want %q", tc.archive, got, tc.want)
		}
	}
}

func TestT4Boundary2ApplyDesktopRespectsBackToLastGoodFalse(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")

	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	orchDir := filepath.Join(a4sxDir, "orchestrator")
	installDir := filepath.Join(tmp, "install")
	for _, d := range []string{orchDir, installDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	journalPath := filepath.Join(orchDir, "update-state.json")

	// Write explicit back_to_last_good: false into ui-prefs.json.
	if err := os.WriteFile(filepath.Join(a4sxDir, "ui-prefs.json"), []byte(`{"back_to_last_good":false}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(installDir, "a4sx-mesh.exe"), []byte("mesh-v1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(installDir, "a4sx.exe"), []byte("cli-v1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(installDir, "a4sx-ipc-proxy.exe"), []byte("proxy-v1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(installDir, "a4sx-watchdog.exe"), []byte("wd-v1"), 0o700); err != nil {
		t.Fatal(err)
	}

	zipBytes, _ := make4BinaryWindowsZip(t, "v2")
	zipPath := filepath.Join(tmp, "a4sx-mesh-0.1.6-beta-windows-amd64.zip")
	if err := os.WriteFile(zipPath, zipBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	zipSHA, zipSize := testSHA256Bytes(zipBytes), int64(len(zipBytes))

	res, err := applyDesktopWindowsZipCore(DesktopApplyOptions{
		ArchivePath:    zipPath,
		TargetPath:     installDir,
		ExpectedSHA256: zipSHA,
		ExpectedSize:   zipSize,
		JournalPath:    journalPath,
		TargetVersion:  "0.1.6-beta",
		PrevVersion:    "0.1.5-beta",
	}, installDir)
	if err != nil {
		t.Fatalf("applyDesktopWindowsZipCore: %v", err)
	}
	if len(res.BackupPaths) != 0 {
		t.Fatalf("expected no retained backups when back_to_last_good=false, got %v", res.BackupPaths)
	}
	if _, err := os.Lstat(updatejournal.V2Path(journalPath)); !os.IsNotExist(err) {
		t.Fatalf("v2 journal must not be created when back_to_last_good=false (err=%v)", err)
	}
	ents, _ := os.ReadDir(installDir)
	for _, ent := range ents {
		if strings.Contains(ent.Name(), ".prev.") {
			t.Fatalf("unexpected retained .prev backup when back_to_last_good=false: %s", ent.Name())
		}
	}
}

func TestT4Boundary3FullLifecycleInstallUpdateRollbackDesktopInstallUpdateAndUninstall(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")

	tmp := t.TempDir()
	srcV1 := filepath.Join(tmp, "src-v1")
	installDir := filepath.Join(tmp, "install")
	stateDir := filepath.Join(tmp, "state")
	homeDir := filepath.Join(tmp, "home")
	for _, d := range []string{srcV1, stateDir, homeDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	v1Files := map[string][]byte{
		ExeName():         []byte("cli-v1-bytes"),
		TrayExeName():     []byte("mesh-v1-bytes"),
		ProxyExeName():    []byte("proxy-v1-bytes"),
		WatchdogExeName(): []byte("watchdog-v1-bytes"),
	}
	recV1 := []byte("recover-v1-unexchanged")
	expectedHashes := make(map[string]string, len(v1Files))
	for name, body := range v1Files {
		writeExecFile(t, filepath.Join(srcV1, name), body)
		expectedHashes[name] = sha256OfBytes(body)
	}
	writeExecFile(t, filepath.Join(srcV1, RecoverExeName()), recV1)
	recSHA := sha256OfBytes(recV1)

	restoreWD := SetExpectedWatchdogSHA256ForTest(expectedHashes[WatchdogExeName()])
	defer restoreWD()

	// Step 1: Fresh Install v1 (0.1.5-beta) with all 4 binaries + a4sx-recover.
	if _, err := Install(InstallOptions{
		InstallDir:                installDir,
		SourceExe:                 filepath.Join(srcV1, ExeName()),
		StateDir:                  stateDir,
		SkipStartMenu:             true,
		RequireAllDesktopBinaries: true,
		ExpectedHashes:            expectedHashes,
		SourceCLIVersion:          "1.0.1",
		SourceAppVersion:          "0.1.5-beta",
		AgyHomeDir:                homeDir,
	}); err != nil {
		t.Fatalf("Install v1: %v", err)
	}

	journalPath := filepath.Join(stateDir, "a4sx", "orchestrator", "update-state.json")
	desktopPath := filepath.Join(installDir, DesktopInstallFileName)

	applyDesktopForPlatform := func(ver, tag string) (*DesktopApplyResult, map[string][]byte) {
		t.Helper()
		if runtime.GOOS == "windows" {
			zipBytes, files := make4BinaryWindowsZip(t, tag)
			zipPath := filepath.Join(tmp, "a4sx-mesh-"+ver+"-windows-amd64.zip")
			if err := os.WriteFile(zipPath, zipBytes, 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := applyDesktopWindowsZipCore(DesktopApplyOptions{
				ArchivePath:    zipPath,
				TargetPath:     installDir,
				ExpectedSHA256: testSHA256Bytes(zipBytes),
				ExpectedSize:   int64(len(zipBytes)),
				JournalPath:    journalPath,
				TargetVersion:  ver,
			}, installDir)
			if err != nil {
				t.Fatalf("apply %s: %v", ver, err)
			}
			return res, files
		}
		tarBytes, files := make4BinaryLinuxTarGz(t, tag)
		tarPath := filepath.Join(tmp, "a4sx-mesh-"+ver+"-linux-amd64.tar.gz")
		if err := os.WriteFile(tarPath, tarBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := applyDesktopLinuxTarGzCore(DesktopApplyOptions{
			ArchivePath:    tarPath,
			TargetPath:     filepath.Join(installDir, TrayExeName()),
			ExpectedSHA256: testSHA256Bytes(tarBytes),
			ExpectedSize:   int64(len(tarBytes)),
			JournalPath:    journalPath,
			TargetVersion:  ver,
		}, filepath.Join(installDir, TrayExeName()))
		if err != nil {
			t.Fatalf("apply %s: %v", ver, err)
		}
		return res, files
	}

	// Step 2: Apply broken v2 (0.1.6-beta) via platform desktop apply path.
	applyV2, v2Files := applyDesktopForPlatform("0.1.6-beta", "v2-broken")
	if len(applyV2.BackupPaths) != 4 {
		t.Fatalf("expected 4 retained .prev backups after v2 apply, got %d (%v)", len(applyV2.BackupPaths), applyV2.BackupPaths)
	}

	// Verify desktop-install.json updated to v2 app_version + v2 file_hashes, keeping recover intact.
	dAfterV2, err := ReadDesktopInstall(desktopPath)
	if err != nil {
		t.Fatalf("ReadDesktopInstall after v2: %v", err)
	}
	if err := ValidateDesktopInstallScope(dAfterV2, installDir); err != nil {
		t.Fatalf("ValidateDesktopInstallScope after v2: %v", err)
	}
	if dAfterV2.AppVersion != "0.1.6-beta" {
		t.Fatalf("desktop-install.json AppVersion after v2 = %q, want 0.1.6-beta", dAfterV2.AppVersion)
	}
	if dAfterV2.FileHashes[TrayExeName()] != sha256OfBytes(v2Files[TrayExeName()]) {
		t.Fatalf("desktop-install.json FileHashes[tray] after v2 mismatch")
	}
	if dAfterV2.RecoverSHA256 != recSHA || !sameCleanPath(dAfterV2.RecoverFile, filepath.Join(installDir, RecoverExeName())) {
		t.Fatalf("desktop-install.json recover metadata corrupted after v2: %+v", dAfterV2)
	}

	// Step 3: ExecuteRollback restores v1 binaries AND restores desktop-install.json to v1!
	rb, err := updatejournal.ExecuteRollback(journalPath, "broken_start")
	if err != nil {
		t.Fatalf("ExecuteRollback: %v", err)
	}
	if rb.State != updatejournal.StateRolledBack || rb.PrevVersion != "0.1.5-beta" || rb.TargetVersion != "0.1.6-beta" {
		t.Fatalf("unexpected journal after rollback: %+v", rb)
	}
	dAfterRB, err := ReadDesktopInstall(desktopPath)
	if err != nil {
		t.Fatalf("ReadDesktopInstall after rollback: %v", err)
	}
	if err := ValidateDesktopInstallScope(dAfterRB, installDir); err != nil {
		t.Fatalf("ValidateDesktopInstallScope after rollback: %v", err)
	}
	if dAfterRB.AppVersion != "0.1.5-beta" {
		t.Fatalf("desktop-install.json AppVersion after rollback = %q, want 0.1.5-beta", dAfterRB.AppVersion)
	}
	for name, body := range v1Files {
		wantH := sha256OfBytes(body)
		if dAfterRB.FileHashes[name] != wantH {
			t.Fatalf("desktop-install.json FileHashes[%s] after rollback = %q, want %q", name, dAfterRB.FileHashes[name], wantH)
		}
		gotDisk, rerr := os.ReadFile(filepath.Join(installDir, name))
		if rerr != nil || !bytes.Equal(gotDisk, body) {
			t.Fatalf("restored disk file %s mismatch: err=%v", name, rerr)
		}
	}
	if dAfterRB.RecoverSHA256 != recSHA || !sameCleanPath(dAfterRB.RecoverFile, filepath.Join(installDir, RecoverExeName())) {
		t.Fatalf("recover metadata lost after rollback: %+v", dAfterRB)
	}
	if _, ok := dAfterRB.FileHashes[RecoverExeName()]; ok {
		t.Fatal("a4sx-recover must NEVER appear in desktop-install.json file_hashes (pre-#4016 compat)")
	}

	// Step 4: Subsequent update to v3 (0.1.7-beta) WITHOUT explicit PrevVersion picks up v1 (0.1.5-beta), NOT broken v2!
	_, _ = applyDesktopForPlatform("0.1.7-beta", "v3-good")
	jV3, err := updatejournal.Load(journalPath)
	if err != nil {
		t.Fatalf("Load v3 journal: %v", err)
	}
	if jV3.PrevVersion != "0.1.5-beta" || jV3.TargetVersion != "0.1.7-beta" {
		t.Fatalf("v3 journal PrevVersion/TargetVersion = %q/%q, want 0.1.5-beta/0.1.7-beta", jV3.PrevVersion, jV3.TargetVersion)
	}

	// Plant a leftover .failed.<hex> sidecar too and verify Uninstall removes everything cleanly even while pending_verify!
	failedSidecar := filepath.Join(installDir, TrayExeName()+".failed.deadbeef")
	if err := os.WriteFile(failedSidecar, []byte("leftover-failed"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Uninstall(UninstallOptions{
		InstallDir:  installDir,
		StateDir:    stateDir,
		StopProxies: func() error { return nil },
		Reg:         newMemReg(),
		TaskRunner:  newMemTaskRunner(),
		AgyHomeDir:  homeDir,
	}); err != nil {
		t.Fatalf("Uninstall after rollback+v3 pending_verify failed: %v", err)
	}
	if _, err := os.Lstat(installDir); !os.IsNotExist(err) {
		ents, _ := os.ReadDir(installDir)
		names := make([]string, 0, len(ents))
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Fatalf("expected installDir completely removed after Uninstall, remaining files: %v (err=%v)", names, err)
	}
	jAfterUninstall, err := updatejournal.Load(journalPath)
	if err != nil {
		t.Fatalf("Load journal after Uninstall: %v", err)
	}
	if jAfterUninstall.State != updatejournal.StateIdle {
		t.Fatalf("expected journal StateIdle after Uninstall during pending_verify, got %+v", jAfterUninstall)
	}
}

func TestT4FaultAOffModeUpdateClearsStalePendingJournal(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")

	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	orchDir := filepath.Join(a4sxDir, "orchestrator")
	installDir := filepath.Join(tmp, "install")
	for _, d := range []string{orchDir, installDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	journalPath := filepath.Join(orchDir, "update-state.json")
	prefsPath := filepath.Join(a4sxDir, "ui-prefs.json")

	// Seed v1 files in installDir.
	v1Files := map[string][]byte{
		"a4sx-mesh.exe":      []byte("win-mesh-v1"),
		"a4sx.exe":           []byte("win-cli-v1"),
		"a4sx-ipc-proxy.exe": []byte("win-proxy-v1"),
		"a4sx-watchdog.exe":  []byte("win-watchdog-v1"),
	}
	for name, body := range v1Files {
		if err := os.WriteFile(filepath.Join(installDir, name), body, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Step 1: Update v1 -> v2 with rollback ON -> journal is pending_verify.
	v2ZipBytes, _ := make4BinaryWindowsZip(t, "v2")
	v2Zip := filepath.Join(tmp, "a4sx-mesh-0.1.6-beta-windows-amd64.zip")
	if err := os.WriteFile(v2Zip, v2ZipBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := applyDesktopWindowsZipCore(DesktopApplyOptions{
		ArchivePath:    v2Zip,
		TargetPath:     installDir,
		ExpectedSHA256: testSHA256Bytes(v2ZipBytes),
		ExpectedSize:   int64(len(v2ZipBytes)),
		JournalPath:    journalPath,
		TargetVersion:  "0.1.6-beta",
		PrevVersion:    "0.1.5-beta",
	}, installDir); err != nil {
		t.Fatalf("apply v2: %v", err)
	}
	j2, err := updatejournal.Load(journalPath)
	if err != nil || j2.State != updatejournal.StatePendingVerify {
		t.Fatalf("expected pending_verify after v2, got (%+v, %v)", j2, err)
	}

	// Step 2: Switch back_to_last_good OFF and update to good v3.
	if err := os.WriteFile(prefsPath, []byte(`{"back_to_last_good":false}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v3ZipBytes, v3Files := make4BinaryWindowsZip(t, "v3-good")
	v3Zip := filepath.Join(tmp, "a4sx-mesh-0.1.7-beta-windows-amd64.zip")
	if err := os.WriteFile(v3Zip, v3ZipBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := applyDesktopWindowsZipCore(DesktopApplyOptions{
		ArchivePath:    v3Zip,
		TargetPath:     installDir,
		ExpectedSHA256: testSHA256Bytes(v3ZipBytes),
		ExpectedSize:   int64(len(v3ZipBytes)),
		JournalPath:    journalPath,
		TargetVersion:  "0.1.7-beta",
		PrevVersion:    "0.1.6-beta",
	}, installDir); err != nil {
		t.Fatalf("apply v3 (off-mode): %v", err)
	}

	// Step 3: Switch back_to_last_good back ON and simulate watchdog startup check.
	if err := os.WriteFile(prefsPath, []byte(`{"back_to_last_good":true}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	jAfter, shouldRollback, err := updatejournal.RecordBootAttempt(journalPath, true)
	if err != nil {
		t.Fatalf("RecordBootAttempt after v3: %v", err)
	}
	if shouldRollback || jAfter.State != updatejournal.StateIdle {
		t.Fatalf("Fault A regression: expected StateIdle & shouldRollback=false, got state=%q shouldRollback=%v (%+v)", jAfter.State, shouldRollback, jAfter)
	}
	// Verify v3 binaries are completely intact (never rolled back to v1).
	for name, want := range v3Files {
		got, err := os.ReadFile(filepath.Join(installDir, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("v3 file %s corrupted or rolled back: got=%q want=%q err=%v", name, got, want, err)
		}
	}
}

func TestT4FaultBUninstallAndFreshInstallClearStalePendingJournal(t *testing.T) {
	t.Run("uninstall_then_fresh_install_v3", func(t *testing.T) {
		t.Setenv(RollbackJournalEnv, "1")

		tmp := t.TempDir()
		srcV1 := filepath.Join(tmp, "src-v1")
		srcV3 := filepath.Join(tmp, "src-v3")
		installDir := filepath.Join(tmp, "install")
		stateDir := filepath.Join(tmp, "state")
		homeDir := filepath.Join(tmp, "home")
		for _, d := range []string{srcV1, srcV3, stateDir, homeDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}

		v1Files := map[string][]byte{
			ExeName():         []byte("cli-v1"),
			TrayExeName():     []byte("mesh-v1"),
			ProxyExeName():    []byte("proxy-v1"),
			WatchdogExeName(): []byte("watchdog-v1"),
		}
		v1Hashes := make(map[string]string, len(v1Files))
		for name, body := range v1Files {
			writeExecFile(t, filepath.Join(srcV1, name), body)
			v1Hashes[name] = sha256OfBytes(body)
		}
		restoreWD1 := SetExpectedWatchdogSHA256ForTest(v1Hashes[WatchdogExeName()])
		if _, err := Install(InstallOptions{
			InstallDir:                installDir,
			SourceExe:                 filepath.Join(srcV1, ExeName()),
			StateDir:                  stateDir,
			SkipStartMenu:             true,
			RequireAllDesktopBinaries: true,
			ExpectedHashes:            v1Hashes,
			SourceCLIVersion:          "1.0.1",
			SourceAppVersion:          "0.1.5-beta",
			AgyHomeDir:                homeDir,
		}); err != nil {
			restoreWD1()
			t.Fatalf("Install v1: %v", err)
		}
		restoreWD1()

		journalPath := resolveDesktopJournalPathForStateDir(stateDir)
		// Arm v2 pending_verify via platform apply.
		if runtime.GOOS == "windows" {
			v2Bytes, _ := make4BinaryWindowsZip(t, "v2")
			v2Path := filepath.Join(tmp, "a4sx-mesh-0.1.6-beta-windows-amd64.zip")
			if err := os.WriteFile(v2Path, v2Bytes, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := applyDesktopWindowsZipCore(DesktopApplyOptions{
				ArchivePath:    v2Path,
				TargetPath:     installDir,
				ExpectedSHA256: testSHA256Bytes(v2Bytes),
				ExpectedSize:   int64(len(v2Bytes)),
				JournalPath:    journalPath,
				TargetVersion:  "0.1.6-beta",
			}, installDir); err != nil {
				t.Fatalf("apply v2: %v", err)
			}
		} else {
			v2Bytes, _ := make4BinaryLinuxTarGz(t, "v2")
			v2Path := filepath.Join(tmp, "a4sx-mesh-0.1.6-beta-linux-amd64.tar.gz")
			if err := os.WriteFile(v2Path, v2Bytes, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := applyDesktopLinuxTarGzCore(DesktopApplyOptions{
				ArchivePath:    v2Path,
				TargetPath:     filepath.Join(installDir, TrayExeName()),
				ExpectedSHA256: testSHA256Bytes(v2Bytes),
				ExpectedSize:   int64(len(v2Bytes)),
				JournalPath:    journalPath,
				TargetVersion:  "0.1.6-beta",
			}, filepath.Join(installDir, TrayExeName())); err != nil {
				t.Fatalf("apply v2: %v", err)
			}
		}

		// Uninstall while pending_verify (even with A4SX_ROLLBACK_JOURNAL off!).
		t.Setenv(RollbackJournalEnv, "")
		if _, err := Uninstall(UninstallOptions{
			InstallDir:  installDir,
			StateDir:    stateDir,
			StopProxies: func() error { return nil },
			Reg:         newMemReg(),
			TaskRunner:  newMemTaskRunner(),
			AgyHomeDir:  homeDir,
		}); err != nil {
			t.Fatalf("Uninstall: %v", err)
		}
		jUn, err := updatejournal.Load(journalPath)
		if err != nil || jUn.State != updatejournal.StateIdle {
			t.Fatalf("expected StateIdle immediately after Uninstall, got (%+v, %v)", jUn, err)
		}

		// Re-enable rollback journal and fresh Install v3.
		t.Setenv(RollbackJournalEnv, "1")
		v3Files := map[string][]byte{
			ExeName():         []byte("cli-v3-good"),
			TrayExeName():     []byte("mesh-v3-good"),
			ProxyExeName():    []byte("proxy-v3-good"),
			WatchdogExeName(): []byte("watchdog-v3-good"),
		}
		v3Hashes := make(map[string]string, len(v3Files))
		for name, body := range v3Files {
			writeExecFile(t, filepath.Join(srcV3, name), body)
			v3Hashes[name] = sha256OfBytes(body)
		}
		restoreWD3 := SetExpectedWatchdogSHA256ForTest(v3Hashes[WatchdogExeName()])
		defer restoreWD3()
		if _, err := Install(InstallOptions{
			InstallDir:                installDir,
			SourceExe:                 filepath.Join(srcV3, ExeName()),
			StateDir:                  stateDir,
			SkipStartMenu:             true,
			RequireAllDesktopBinaries: true,
			ExpectedHashes:            v3Hashes,
			SourceCLIVersion:          "1.0.2",
			SourceAppVersion:          "0.1.7-beta",
			AgyHomeDir:                homeDir,
		}); err != nil {
			t.Fatalf("Install v3: %v", err)
		}

		// Watchdog startup check must see idle, no rollback, v3 intact.
		jAfter, shouldRollback, err := updatejournal.RecordBootAttempt(journalPath, true)
		if err != nil {
			t.Fatalf("RecordBootAttempt after fresh Install v3: %v", err)
		}
		if shouldRollback || jAfter.State != updatejournal.StateIdle {
			t.Fatalf("Fault B regression: expected StateIdle & shouldRollback=false, got state=%q shouldRollback=%v", jAfter.State, shouldRollback)
		}
		for name, want := range v3Files {
			got, err := os.ReadFile(filepath.Join(installDir, name))
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("v3 file %s mismatch: err=%v", name, err)
			}
		}
	})

	t.Run("fresh_install_clears_stale_pending_from_older_uninstall", func(t *testing.T) {
		tmp := t.TempDir()
		srcV3 := filepath.Join(tmp, "src-v3")
		installDir := filepath.Join(tmp, "install")
		stateDir := filepath.Join(tmp, "state")
		homeDir := filepath.Join(tmp, "home")
		for _, d := range []string{srcV3, stateDir, homeDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		// Simulate an older uninstaller that removed installDir/.prev but left a stale pending_verify journal.
		journalPath := resolveDesktopJournalPathForStateDir(stateDir)
		if err := os.MkdirAll(installDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
			JournalPath:   journalPath,
			Kind:          updatejournal.KindDesktopFiles,
			InstallDir:    installDir,
			TargetVersion: "0.1.6-beta",
			PrevVersion:   "0.1.5-beta",
			Files: []updatejournal.FileEntry{{
				RelPath:      ExeName(),
				PrevRelPath:  ExeName() + ".prev.0123456789abcdef",
				PrevSHA256:   strings.Repeat("a", 64),
				TargetSHA256: strings.Repeat("b", 64),
			}},
		}); err != nil {
			t.Fatalf("seed stale pending journal: %v", err)
		}
		_ = os.RemoveAll(installDir)

		v3CLI := []byte("cli-v3-fresh")
		writeExecFile(t, filepath.Join(srcV3, ExeName()), v3CLI)
		if _, err := Install(InstallOptions{
			InstallDir:    installDir,
			SourceExe:     filepath.Join(srcV3, ExeName()),
			StateDir:      stateDir,
			SkipStartMenu: true,
			AgyHomeDir:    homeDir,
		}); err != nil {
			t.Fatalf("fresh Install v3: %v", err)
		}
		jAfter, shouldRollback, err := updatejournal.RecordBootAttempt(journalPath, true)
		if err != nil {
			t.Fatalf("RecordBootAttempt: %v", err)
		}
		if shouldRollback || jAfter.State != updatejournal.StateIdle {
			t.Fatalf("expected stale journal cleared by fresh Install, got state=%q shouldRollback=%v", jAfter.State, shouldRollback)
		}
	})
}

func TestT4RollingBackPreservedOnHalfwayFailedOffModeApplyAndInstall(t *testing.T) {
	t.Run("off_mode_apply_halfway_failure_keeps_rolling_back_and_rollback_succeeds", func(t *testing.T) {
		tmp := t.TempDir()
		a4sxDir := filepath.Join(tmp, "a4sx")
		orchDir := filepath.Join(a4sxDir, "orchestrator")
		installDir := filepath.Join(tmp, "install")
		for _, d := range []string{orchDir, installDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		journalPath := filepath.Join(orchDir, "update-state.json")

		// Seed v1 binaries and run v1 -> v2 with rollback ON so .prev backups exist.
		t.Setenv(RollbackJournalEnv, "1")
		v1Files := map[string][]byte{
			"a4sx-mesh.exe":      []byte("win-mesh-v1"),
			"a4sx.exe":           []byte("win-cli-v1"),
			"a4sx-ipc-proxy.exe": []byte("win-proxy-v1"),
			"a4sx-watchdog.exe":  []byte("win-watchdog-v1"),
		}
		for name, body := range v1Files {
			if err := os.WriteFile(filepath.Join(installDir, name), body, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		v2Bytes, _ := make4BinaryWindowsZip(t, "v2")
		v2Zip := filepath.Join(tmp, "a4sx-mesh-0.1.6-beta-windows-amd64.zip")
		if err := os.WriteFile(v2Zip, v2Bytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := applyDesktopWindowsZipCore(DesktopApplyOptions{
			ArchivePath:    v2Zip,
			TargetPath:     installDir,
			ExpectedSHA256: testSHA256Bytes(v2Bytes),
			ExpectedSize:   int64(len(v2Bytes)),
			JournalPath:    journalPath,
			TargetVersion:  "0.1.6-beta",
			PrevVersion:    "0.1.5-beta",
		}, installDir); err != nil {
			t.Fatalf("apply v2: %v", err)
		}

		// Transition the v2 journal on disk to StateRollingBack (simulating interrupted Phase 1 rollback).
		v2Path := updatejournal.V2Path(journalPath)
		raw, err := os.ReadFile(v2Path)
		if err != nil {
			t.Fatal(err)
		}
		var jv2 updatejournal.JournalV2
		if err := json.Unmarshal(raw, &jv2); err != nil {
			t.Fatal(err)
		}
		jv2.State = updatejournal.StateRollingBack
		updated, err := json.MarshalIndent(&jv2, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(v2Path, append(updated, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}

		// Turn rollback OFF and attempt an off-mode v3 apply that fails halfway during swap.
		t.Setenv(RollbackJournalEnv, "")
		v3Bytes, _ := make4BinaryWindowsZip(t, "v3-fail")
		v3Zip := filepath.Join(tmp, "a4sx-mesh-0.1.7-beta-windows-amd64.zip")
		if err := os.WriteFile(v3Zip, v3Bytes, 0o600); err != nil {
			t.Fatal(err)
		}
		origRename := desktopRenameFunc
		t.Cleanup(func() { desktopRenameFunc = origRename })
		renameCalls := 0
		desktopRenameFunc = func(oldpath, newpath string) error {
			renameCalls++
			if renameCalls == 3 {
				return errors.New("injected mid-swap rename failure")
			}
			return origRename(oldpath, newpath)
		}

		if _, err := applyDesktopWindowsZipCore(DesktopApplyOptions{
			ArchivePath:    v3Zip,
			TargetPath:     installDir,
			ExpectedSHA256: testSHA256Bytes(v3Bytes),
			ExpectedSize:   int64(len(v3Bytes)),
			JournalPath:    journalPath,
			TargetVersion:  "0.1.7-beta",
			PrevVersion:    "0.1.6-beta",
		}, installDir); err == nil {
			t.Fatal("expected injected mid-swap failure")
		}
		desktopRenameFunc = origRename

		// Journal MUST still be StateRollingBack!
		jStill, err := updatejournal.Load(journalPath)
		if err != nil {
			t.Fatalf("Load after failed off-mode apply: %v", err)
		}
		if jStill.State != updatejournal.StateRollingBack {
			t.Fatalf("rolling_back journal was prematurely cleared on halfway failure: got %+v", jStill)
		}

		// ExecuteRollback MUST still recover v1 cleanly!
		rb, err := updatejournal.ExecuteRollback(journalPath, "resume_after_failed_apply")
		if err != nil {
			t.Fatalf("ExecuteRollback after failed off-mode apply: %v", err)
		}
		if rb.State != updatejournal.StateRolledBack {
			t.Fatalf("expected StateRolledBack, got %+v", rb)
		}
		for name, want := range v1Files {
			got, err := os.ReadFile(filepath.Join(installDir, name))
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("recovered v1 file %s mismatch: got=%q want=%q err=%v", name, got, want, err)
			}
		}
	})

	t.Run("fresh_install_halfway_failure_keeps_rolling_back_and_rollback_succeeds", func(t *testing.T) {
		tmp := t.TempDir()
		srcV3 := filepath.Join(tmp, "src-v3")
		installDir := filepath.Join(tmp, "install")
		stateDir := filepath.Join(tmp, "state")
		homeDir := filepath.Join(tmp, "home")
		for _, d := range []string{srcV3, installDir, stateDir, homeDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		journalPath := resolveDesktopJournalPathForStateDir(stateDir)

		// Seed a rolling_back journal with valid .prev backup in installDir (no manifest/exe so freshInstall=true).
		v1Bytes := []byte("cli-v1-recover-me")
		prevRel := ExeName() + ".prev.0123456789abcdef"
		writeExecFile(t, filepath.Join(installDir, prevRel), v1Bytes)
		if _, err := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
			JournalPath:   journalPath,
			Kind:          updatejournal.KindDesktopFiles,
			InstallDir:    installDir,
			TargetVersion: "0.1.6-beta",
			PrevVersion:   "0.1.5-beta",
			Files: []updatejournal.FileEntry{{
				RelPath:      ExeName(),
				PrevRelPath:  prevRel,
				PrevSHA256:   sha256OfBytes(v1Bytes),
				TargetSHA256: sha256OfBytes([]byte("cli-v2")),
			}},
		}); err != nil {
			t.Fatalf("BeginPendingSet: %v", err)
		}
		v2Path := updatejournal.V2Path(journalPath)
		raw, err := os.ReadFile(v2Path)
		if err != nil {
			t.Fatal(err)
		}
		var jv2 updatejournal.JournalV2
		if err := json.Unmarshal(raw, &jv2); err != nil {
			t.Fatal(err)
		}
		jv2.State = updatejournal.StateRollingBack
		updated, err := json.MarshalIndent(&jv2, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(v2Path, append(updated, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}

		// Run a fresh Install that fails halfway (CreateShortcut returns error after copying).
		v3Files := map[string][]byte{
			ExeName():         []byte("cli-v3"),
			TrayExeName():     []byte("mesh-v3"),
			ProxyExeName():    []byte("proxy-v3"),
			WatchdogExeName(): []byte("watchdog-v3"),
		}
		v3Hashes := make(map[string]string, len(v3Files))
		for name, body := range v3Files {
			writeExecFile(t, filepath.Join(srcV3, name), body)
			v3Hashes[name] = sha256OfBytes(body)
		}
		restoreWD := SetExpectedWatchdogSHA256ForTest(v3Hashes[WatchdogExeName()])
		defer restoreWD()

		if _, err := Install(InstallOptions{
			InstallDir:                installDir,
			SourceExe:                 filepath.Join(srcV3, ExeName()),
			StateDir:                  stateDir,
			StartMenuDir:              filepath.Join(tmp, "startmenu"),
			CreateShortcut:            func(string, string) error { return errors.New("injected shortcut failure") },
			RequireAllDesktopBinaries: true,
			ExpectedHashes:            v3Hashes,
			SourceCLIVersion:          "1.0.2",
			SourceAppVersion:          "0.1.7-beta",
			AgyHomeDir:                homeDir,
		}); err == nil {
			t.Fatal("expected Install to fail on CreateShortcut")
		}

		// Journal MUST still be StateRollingBack!
		jStill, err := updatejournal.Load(journalPath)
		if err != nil {
			t.Fatalf("Load after failed Install: %v", err)
		}
		if jStill.State != updatejournal.StateRollingBack {
			t.Fatalf("rolling_back journal was prematurely cleared on halfway Install failure: got %+v", jStill)
		}

		// ExecuteRollback MUST still recover v1 cleanly!
		rb, err := updatejournal.ExecuteRollback(journalPath, "resume_after_failed_install")
		if err != nil {
			t.Fatalf("ExecuteRollback after failed Install: %v", err)
		}
		if rb.State != updatejournal.StateRolledBack {
			t.Fatalf("expected StateRolledBack, got %+v", rb)
		}
		got, err := os.ReadFile(filepath.Join(installDir, ExeName()))
		if err != nil || !bytes.Equal(got, v1Bytes) {
			t.Fatalf("recovered v1 binary mismatch: got=%q want=%q err=%v", got, v1Bytes, err)
		}
	})
}

func TestT4OffModeOperationsCreateNoJournalOrLockFiles(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "")

	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	installDir := filepath.Join(tmp, "install")
	stateDir := filepath.Join(tmp, "state")
	homeDir := filepath.Join(tmp, "home")
	for _, d := range []string{srcDir, stateDir, homeDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	journalPath := resolveDesktopJournalPathForStateDir(stateDir)
	assertNoJournalArtifacts := func(step string) {
		t.Helper()
		for _, p := range []string{journalPath, updatejournal.V2Path(journalPath), updatejournal.LockPath(journalPath)} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("%s must not create %s (err=%v)", step, p, err)
			}
		}
	}

	// 1. Fresh Install (off-mode) creates zero journal/lock files.
	writeExecFile(t, filepath.Join(srcDir, ExeName()), []byte("cli-v1"))
	if _, err := Install(InstallOptions{
		InstallDir:    installDir,
		SourceExe:     filepath.Join(srcDir, ExeName()),
		StateDir:      stateDir,
		SkipStartMenu: true,
		AgyHomeDir:    homeDir,
	}); err != nil {
		t.Fatalf("Install: %v", err)
	}
	assertNoJournalArtifacts("Install")

	// 2. Off-mode ApplyDesktopUpdate creates zero journal/lock files.
	zipDir := filepath.Join(tmp, "zip-install")
	if err := os.MkdirAll(zipDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(zipDir, "a4sx-mesh.exe"), []byte("mesh-v1"), 0o700); err != nil {
		t.Fatal(err)
	}
	zipBytes, _ := make4BinaryWindowsZip(t, "v2")
	zipPath := filepath.Join(tmp, "a4sx-mesh-0.1.6-beta-windows-amd64.zip")
	if err := os.WriteFile(zipPath, zipBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := applyDesktopWindowsZipCore(DesktopApplyOptions{
		ArchivePath:    zipPath,
		TargetPath:     zipDir,
		ExpectedSHA256: testSHA256Bytes(zipBytes),
		ExpectedSize:   int64(len(zipBytes)),
		JournalPath:    journalPath,
		TargetVersion:  "0.1.6-beta",
		PrevVersion:    "0.1.5-beta",
	}, zipDir); err != nil {
		t.Fatalf("applyDesktopWindowsZipCore: %v", err)
	}
	assertNoJournalArtifacts("ApplyDesktopUpdate")

	// 3. Uninstall (off-mode) creates zero journal/lock files.
	if _, err := Uninstall(UninstallOptions{
		InstallDir:  installDir,
		StateDir:    stateDir,
		StopProxies: func() error { return nil },
		Reg:         newMemReg(),
		TaskRunner:  newMemTaskRunner(),
		AgyHomeDir:  homeDir,
	}); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	assertNoJournalArtifacts("Uninstall")
}
