package install

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

func sha256OfBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writeExecFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o700); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func parseTaskExecFromXML(t *testing.T, utf8XML string) (cmd, args, workDir string) {
	t.Helper()
	idx := strings.Index(utf8XML, "<Task")
	if idx < 0 {
		t.Fatalf("missing <Task in xml:\n%s", utf8XML)
	}
	var doc struct {
		Actions struct {
			Exec struct {
				Command          string `xml:"Command"`
				Arguments        string `xml:"Arguments"`
				WorkingDirectory string `xml:"WorkingDirectory"`
			} `xml:"Exec"`
		} `xml:"Actions"`
	}
	if err := xml.Unmarshal([]byte(utf8XML[idx:]), &doc); err != nil {
		t.Fatalf("unmarshal task xml: %v\n%s", err, utf8XML)
	}
	return doc.Actions.Exec.Command, doc.Actions.Exec.Arguments, doc.Actions.Exec.WorkingDirectory
}

func TestInstallRecoverLifecyclePendingVerifyAndPostConfirmHealthy(t *testing.T) {
	root := t.TempDir()
	srcV1 := filepath.Join(root, "src-v1")
	srcV2 := filepath.Join(root, "src-v2")
	srcV3 := filepath.Join(root, "src-v3")
	installDir := filepath.Join(root, "install")
	stateDir := filepath.Join(root, "state")
	for _, d := range []string{srcV1, srcV2, srcV3, stateDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	cliV1 := []byte("cli-v1")
	wdV1 := []byte("watchdog-v1")
	recV1 := []byte("recover-v1-stable")
	writeExecFile(t, filepath.Join(srcV1, ExeName()), cliV1)
	writeExecFile(t, filepath.Join(srcV1, WatchdogExeName()), wdV1)
	writeExecFile(t, filepath.Join(srcV1, RecoverExeName()), recV1)

	restoreWD1 := SetExpectedWatchdogSHA256ForTest(sha256OfBytes(wdV1))
	defer restoreWD1()

	// 1) Fresh install with sibling a4sx-recover -> installs a4sx-recover and records it in desktop-install.json.
	res1, err := Install(InstallOptions{
		InstallDir:    installDir,
		SourceExe:     filepath.Join(srcV1, ExeName()),
		StateDir:      stateDir,
		SkipStartMenu: true,
		AgyHomeDir:    filepath.Join(root, "home"),
	})
	if err != nil {
		t.Fatalf("fresh Install with a4sx-recover failed: %v", err)
	}

	installedRecover := filepath.Join(installDir, RecoverExeName())
	gotRec1, err := os.ReadFile(installedRecover)
	if err != nil {
		t.Fatalf("read installed a4sx-recover: %v", err)
	}
	if !bytes.Equal(gotRec1, recV1) {
		t.Fatalf("installed a4sx-recover = %q, want %q", gotRec1, recV1)
	}

	// Verify install-manifest.json stays strictly CLI 1.0.1/1.0.2 compatible (does NOT put a4sx-recover in Manifest.Files)
	// and desktop-install.json tracks a4sx-recover in RecoverFile + RecoverSHA256 (never in ExtraFiles or FileHashes).
	diskM, err := ReadManifest(filepath.Join(installDir, ManifestFileName))
	if err != nil {
		t.Fatalf("ReadManifest: %v", err)
	}
	if err := ValidateManifestScope(diskM, ManifestScope{InstallDir: installDir, StateDir: stateDir}); err != nil {
		t.Fatalf("ValidateManifestScope: %v", err)
	}
	if manifestHasFile(diskM, installedRecover) {
		t.Fatalf("install-manifest.json Files must stay 1.0.1/1.0.2-compatible without a4sx-recover: %v", diskM.Files)
	}
	if res1.DesktopInstall == nil || !desktopInstallHasFile(res1.DesktopInstall, installedRecover) || !sameCleanPath(res1.DesktopInstall.RecoverFile, installedRecover) {
		t.Fatalf("desktop-install.json RecoverFile missing %s: %+v", installedRecover, res1.DesktopInstall)
	}
	diskD, err := ReadDesktopInstall(filepath.Join(installDir, DesktopInstallFileName))
	if err != nil {
		t.Fatalf("ReadDesktopInstall: %v", err)
	}
	if err := ValidateDesktopInstallScope(diskD, installDir); err != nil {
		t.Fatalf("ValidateDesktopInstallScope: %v", err)
	}
	for _, f := range diskD.ExtraFiles {
		if sameCleanPath(f, installedRecover) {
			t.Fatalf("a4sx-recover must not appear in ExtraFiles (breaks pre-#4016 allowlist): %v", diskD.ExtraFiles)
		}
	}
	if _, hasRecoverHash := diskD.FileHashes[RecoverExeName()]; hasRecoverHash {
		t.Fatalf("a4sx-recover must not appear in FileHashes (breaks pre-#4016 allowlist): %v", diskD.FileHashes)
	}
	if diskD.RecoverSHA256 != sha256OfBytes(recV1) {
		t.Fatalf("desktop-install.json recover_sha256 = %q, want %q", diskD.RecoverSHA256, sha256OfBytes(recV1))
	}

	// 2) Arm pending_verify in the rollback journal (CanCleanupPrev == false).
	// Re-installing with a newer a4sx-recover MUST preserve the existing a4sx-recover untouched!
	journalPath := resolveDesktopJournalPathForStateDir(stateDir)
	prevCLI := filepath.Join(installDir, ExeName()+".prev.0123456789abcdef")
	writeExecFile(t, prevCLI, cliV1)
	if _, err := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
		JournalPath:   journalPath,
		Kind:          updatejournal.KindDesktopFiles,
		InstallDir:    installDir,
		TargetVersion: "0.2.0",
		PrevVersion:   "0.1.9",
		Files: []updatejournal.FileEntry{
			{
				RelPath:      ExeName(),
				PrevRelPath:  ExeName() + ".prev.0123456789abcdef",
				PrevSHA256:   sha256OfBytes(cliV1),
				TargetSHA256: sha256OfBytes([]byte("cli-v2")),
			},
		},
	}); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}
	if canClean, err := updatejournal.CanCleanupPrev(journalPath); err != nil || canClean {
		t.Fatalf("CanCleanupPrev during pending_verify = (%v, %v), want (false, nil)", canClean, err)
	}

	cliV2 := []byte("cli-v2")
	wdV2 := []byte("watchdog-v2")
	recV2 := []byte("recover-v2-blocked-during-pending-verify")
	writeExecFile(t, filepath.Join(srcV2, ExeName()), cliV2)
	writeExecFile(t, filepath.Join(srcV2, WatchdogExeName()), wdV2)
	writeExecFile(t, filepath.Join(srcV2, RecoverExeName()), recV2)
	restoreWD2 := SetExpectedWatchdogSHA256ForTest(sha256OfBytes(wdV2))
	defer restoreWD2()

	if _, err := Install(InstallOptions{
		InstallDir:    installDir,
		SourceExe:     filepath.Join(srcV2, ExeName()),
		StateDir:      stateDir,
		SkipStartMenu: true,
		AgyHomeDir:    filepath.Join(root, "home"),
	}); err != nil {
		t.Fatalf("Install during pending_verify failed: %v", err)
	}

	gotCLI2, err := os.ReadFile(filepath.Join(installDir, ExeName()))
	if err != nil || !bytes.Equal(gotCLI2, cliV2) {
		t.Fatalf("a4sx was not updated: got=%q err=%v", gotCLI2, err)
	}
	gotRecDuringPending, err := os.ReadFile(installedRecover)
	if err != nil {
		t.Fatalf("read a4sx-recover during pending_verify: %v", err)
	}
	if !bytes.Equal(gotRecDuringPending, recV1) {
		t.Fatalf("a4sx-recover MUST NOT be overwritten during pending_verify: got %q, want %q", gotRecDuringPending, recV1)
	}
	diskD2, err := ReadDesktopInstall(filepath.Join(installDir, DesktopInstallFileName))
	if err != nil {
		t.Fatalf("ReadDesktopInstall after pending_verify install: %v", err)
	}
	if !sameCleanPath(diskD2.RecoverFile, installedRecover) {
		t.Fatalf("a4sx-recover must stay recorded in RecoverFile while preserved: %+v", diskD2)
	}
	if diskD2.RecoverSHA256 != sha256OfBytes(recV1) {
		t.Fatalf("preserved recover_sha256 = %q, want %q", diskD2.RecoverSHA256, sha256OfBytes(recV1))
	}

	// 3) Because Step 2 installed cliV2 whose SHA-256 matches the pending_verify journal's
	// TargetSHA256, the waiting journal remained open. ConfirmHealthy -> committed
	// (CanCleanupPrev == true), and re-installing with a newer a4sx-recover MUST now update it!
	committed, _, err := updatejournal.ConfirmHealthy(journalPath, 10*time.Second, 5*time.Second)
	if err != nil || !committed {
		t.Fatalf("ConfirmHealthy = (%v, %v), want (true, nil)", committed, err)
	}
	if canClean, err := updatejournal.CanCleanupPrev(journalPath); err != nil || !canClean {
		t.Fatalf("CanCleanupPrev after ConfirmHealthy = (%v, %v), want (true, nil)", canClean, err)
	}

	cliV3 := []byte("cli-v3")
	wdV3 := []byte("watchdog-v3")
	recV3 := []byte("recover-v3-post-commit")
	writeExecFile(t, filepath.Join(srcV3, ExeName()), cliV3)
	writeExecFile(t, filepath.Join(srcV3, WatchdogExeName()), wdV3)
	writeExecFile(t, filepath.Join(srcV3, RecoverExeName()), recV3)
	restoreWD3 := SetExpectedWatchdogSHA256ForTest(sha256OfBytes(wdV3))
	defer restoreWD3()

	if _, err := Install(InstallOptions{
		InstallDir:    installDir,
		SourceExe:     filepath.Join(srcV3, ExeName()),
		StateDir:      stateDir,
		SkipStartMenu: true,
		AgyHomeDir:    filepath.Join(root, "home"),
	}); err != nil {
		t.Fatalf("Install post-ConfirmHealthy failed: %v", err)
	}

	gotRecPostCommit, err := os.ReadFile(installedRecover)
	if err != nil {
		t.Fatalf("read a4sx-recover post-ConfirmHealthy: %v", err)
	}
	if !bytes.Equal(gotRecPostCommit, recV3) {
		t.Fatalf("a4sx-recover was not updated post-ConfirmHealthy: got %q, want %q", gotRecPostCommit, recV3)
	}
	diskD3, err := ReadDesktopInstall(filepath.Join(installDir, DesktopInstallFileName))
	if err != nil {
		t.Fatalf("ReadDesktopInstall post-ConfirmHealthy: %v", err)
	}
	if diskD3.RecoverSHA256 != sha256OfBytes(recV3) {
		t.Fatalf("post-commit recover_sha256 = %q, want %q", diskD3.RecoverSHA256, sha256OfBytes(recV3))
	}
}

func TestInstallRecoverSymlinkSafety(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	installDir := filepath.Join(root, "install")
	stateDir := filepath.Join(root, "state")
	for _, d := range []string{srcDir, installDir, stateDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	target := filepath.Join(root, "real-recover")
	writeExecFile(t, target, []byte("real-recover"))
	writeExecFile(t, filepath.Join(srcDir, ExeName()), []byte("cli"))

	// Symlinked source a4sx-recover must be refused.
	srcRec := filepath.Join(srcDir, RecoverExeName())
	if err := os.Symlink(target, srcRec); err != nil {
		t.Fatalf("symlink src recover: %v", err)
	}
	if _, err := Install(InstallOptions{
		InstallDir:    installDir,
		SourceExe:     filepath.Join(srcDir, ExeName()),
		StateDir:      stateDir,
		SkipStartMenu: true,
		AgyHomeDir:    filepath.Join(root, "home"),
	}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("symlinked source a4sx-recover: got %v, want ErrUnsafePath", err)
	}

	// Regular source + symlinked destination a4sx-recover must also be refused.
	if err := os.Remove(srcRec); err != nil {
		t.Fatal(err)
	}
	writeExecFile(t, srcRec, []byte("regular-recover"))
	dstRec := filepath.Join(installDir, RecoverExeName())
	if err := os.Symlink(target, dstRec); err != nil {
		t.Fatalf("symlink dst recover: %v", err)
	}
	if _, err := Install(InstallOptions{
		InstallDir:    installDir,
		SourceExe:     filepath.Join(srcDir, ExeName()),
		StateDir:      stateDir,
		SkipStartMenu: true,
		AgyHomeDir:    filepath.Join(root, "home"),
	}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("symlinked dst a4sx-recover: got %v, want ErrUnsafePath", err)
	}
}

func TestApplyDesktopUpdateNeverSwapsRecoverDuringPendingVerify(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")

	root := t.TempDir()
	targetDir := filepath.Join(root, "install")
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Live v1 installation including existing a4sx-recover.exe.
	origRecover := []byte("recover-v1-must-never-swap")
	writeExecFile(t, filepath.Join(targetDir, "a4sx-mesh.exe"), []byte("mesh-v1"))
	writeExecFile(t, filepath.Join(targetDir, "a4sx.exe"), []byte("cli-v1"))
	writeExecFile(t, filepath.Join(targetDir, "a4sx-ipc-proxy.exe"), []byte("proxy-v1"))
	writeExecFile(t, filepath.Join(targetDir, "a4sx-watchdog.exe"), []byte("wd-v1"))
	writeExecFile(t, filepath.Join(targetDir, "a4sx-recover.exe"), origRecover)

	// Build a v2 zip that also contains a4sx-recover.exe.
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	archiveFiles := map[string][]byte{
		"a4sx-mesh.exe":      []byte("mesh-v2"),
		"a4sx.exe":           []byte("cli-v2"),
		"a4sx-ipc-proxy.exe": []byte("proxy-v2"),
		"a4sx-watchdog.exe":  []byte("wd-v2"),
		"a4sx-recover.exe":   []byte("recover-v2-should-be-skipped"),
	}
	for name, content := range archiveFiles {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	zipBytes := zbuf.Bytes()
	zipPath := filepath.Join(root, "a4sx-desktop-v0.2.0-windows-amd64.zip")
	if err := os.WriteFile(zipPath, zipBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	journalPath := filepath.Join(stateDir, "a4sx", "orchestrator", "update-state.json")
	if _, err := applyDesktopWindowsZipCore(DesktopApplyOptions{
		ArchivePath:    zipPath,
		ExpectedSize:   int64(len(zipBytes)),
		ExpectedSHA256: sha256OfBytes(zipBytes),
		TargetPath:     targetDir,
		JournalPath:    journalPath,
		PrevVersion:    "0.1.9",
		TargetVersion:  "0.2.0",
	}, targetDir); err != nil {
		t.Fatalf("applyDesktopWindowsZipCore: %v", err)
	}

	// Main binaries swapped; a4sx-recover.exe MUST remain untouched and absent from journal entries.
	gotMesh, err := os.ReadFile(filepath.Join(targetDir, "a4sx-mesh.exe"))
	if err != nil || string(gotMesh) != "mesh-v2" {
		t.Fatalf("a4sx-mesh.exe = %q err=%v, want mesh-v2", gotMesh, err)
	}
	gotRec, err := os.ReadFile(filepath.Join(targetDir, "a4sx-recover.exe"))
	if err != nil || !bytes.Equal(gotRec, origRecover) {
		t.Fatalf("a4sx-recover.exe was mutated during ApplyDesktopUpdate: got=%q err=%v, want=%q", gotRec, err, origRecover)
	}
	j, err := updatejournal.Load(journalPath)
	if err != nil {
		t.Fatalf("load journal: %v", err)
	}
	if j.State != updatejournal.StatePendingVerify {
		t.Fatalf("journal state = %q, want %q", j.State, updatejournal.StatePendingVerify)
	}
	for _, fe := range j.Files {
		if isRecoverExeName(fe.RelPath) {
			t.Fatalf("journal must never include a4sx-recover entry: %+v", fe)
		}
	}
}

func TestWatchdogTaskCommandRecoverGating(t *testing.T) {
	installDir := filepath.Join(t.TempDir(), "a4sx install")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cliExe := filepath.Join(installDir, ExeName())
	wdExe := filepath.Join(installDir, WatchdogExeName())
	recExe := filepath.Join(installDir, RecoverExeName())

	wdBytes := []byte("watchdog-binary-payload")
	writeExecFile(t, cliExe, []byte("cli-binary-payload"))
	writeExecFile(t, wdExe, wdBytes)
	writeExecFile(t, recExe, []byte("recover-binary-payload"))

	restoreWD := SetExpectedWatchdogSHA256ForTest(sha256OfBytes(wdBytes))
	defer restoreWD()

	userID := "S-1-5-21-100-200-300-1001"
	taskName, err := WatchdogTaskNameForUser(userID)
	if err != nil {
		t.Fatal(err)
	}

	// 1) Switch OFF (default): points directly to a4sx-watchdog, 100% unchanged!
	t.Setenv(RollbackJournalEnv, "")
	gotCmd, gotArgs := WatchdogCommand(cliExe, "", []string{cliExe, wdExe})
	if gotCmd != wdExe || gotArgs != "" {
		t.Fatalf("switch OFF WatchdogCommand = (%q, %q), want (%q, \"\")", gotCmd, gotArgs, wdExe)
	}
	xmlOff, err := BuildWatchdogTaskXMLUTF8(TaskSpec{
		Name:            taskName,
		ExePath:         cliExe,
		WorkDir:         installDir,
		UserID:          userID,
		ManifestFiles:   []string{cliExe, wdExe},
		WatchdogSHA256:  sha256OfBytes(wdBytes),
		RequireWatchdog: true,
	})
	if err != nil {
		t.Fatalf("BuildWatchdogTaskXMLUTF8 switch OFF: %v", err)
	}
	cmdOff, argsOff, _ := parseTaskExecFromXML(t, xmlOff)
	if cmdOff != wdExe || argsOff != "" {
		t.Fatalf("switch OFF XML Exec = (%q, %q), want (%q, \"\")", cmdOff, argsOff, wdExe)
	}

	// 2) Switch ON + a4sx-recover installed: single task wraps a4sx-recover --install-dir ... --watchdog ... -- ...
	t.Setenv(RollbackJournalEnv, "1")
	wantWrappedWDArgs := "--install-dir " + quoteTaskArg(installDir) + " --watchdog " + quoteTaskArg(wdExe) + " --"
	gotCmdOn, gotArgsOn := WatchdogCommand(cliExe, "", []string{cliExe, wdExe})
	if gotCmdOn != recExe || gotArgsOn != wantWrappedWDArgs {
		t.Fatalf("switch ON WatchdogCommand = (%q, %q), want (%q, %q)", gotCmdOn, gotArgsOn, recExe, wantWrappedWDArgs)
	}
	xmlOn, err := BuildWatchdogTaskXMLUTF8(TaskSpec{
		Name:            taskName,
		ExePath:         cliExe,
		WorkDir:         installDir,
		UserID:          userID,
		ManifestFiles:   []string{cliExe, wdExe},
		WatchdogSHA256:  sha256OfBytes(wdBytes),
		RequireWatchdog: true,
	})
	if err != nil {
		t.Fatalf("BuildWatchdogTaskXMLUTF8 switch ON: %v", err)
	}
	cmdOn, argsOn, _ := parseTaskExecFromXML(t, xmlOn)
	if cmdOn != recExe || argsOn != wantWrappedWDArgs {
		t.Fatalf("switch ON XML Exec = (%q, %q), want (%q, %q)", cmdOn, argsOn, recExe, wantWrappedWDArgs)
	}

	// Also verify fallback to a4sx with existing args ("orchestrate --no-tray") wraps them after "--".
	wantWrappedCLIArgs := "--install-dir " + quoteTaskArg(installDir) + " --watchdog " + quoteTaskArg(cliExe) + " -- " + WatchdogTaskDefaultArgs()
	gotCmdCLI, gotArgsCLI := WatchdogCommand(cliExe, "", []string{cliExe})
	if gotCmdCLI != recExe || gotArgsCLI != wantWrappedCLIArgs {
		t.Fatalf("switch ON fallback CLI WatchdogCommand = (%q, %q), want (%q, %q)", gotCmdCLI, gotArgsCLI, recExe, wantWrappedCLIArgs)
	}

	// 3) Switch ON + a4sx-recover absent: falls back cleanly to a4sx-watchdog!
	if err := os.Remove(recExe); err != nil {
		t.Fatal(err)
	}
	gotCmdFallback, gotArgsFallback := WatchdogCommand(cliExe, "", []string{cliExe, wdExe})
	if gotCmdFallback != wdExe || gotArgsFallback != "" {
		t.Fatalf("switch ON without recover WatchdogCommand = (%q, %q), want (%q, \"\")", gotCmdFallback, gotArgsFallback, wdExe)
	}
	xmlFallback, err := BuildWatchdogTaskXMLUTF8(TaskSpec{
		Name:            taskName,
		ExePath:         cliExe,
		WorkDir:         installDir,
		UserID:          userID,
		ManifestFiles:   []string{cliExe, wdExe},
		WatchdogSHA256:  sha256OfBytes(wdBytes),
		RequireWatchdog: true,
	})
	if err != nil {
		t.Fatalf("BuildWatchdogTaskXMLUTF8 switch ON absent recover: %v", err)
	}
	cmdFB, argsFB, _ := parseTaskExecFromXML(t, xmlFallback)
	if cmdFB != wdExe || argsFB != "" {
		t.Fatalf("switch ON absent recover XML Exec = (%q, %q), want (%q, \"\")", cmdFB, argsFB, wdExe)
	}

	// 4) Switch ON + symlinked a4sx-recover (Unix): never wraps symlink, falls back cleanly to a4sx-watchdog.
	if runtime.GOOS != "windows" {
		other := filepath.Join(t.TempDir(), "evil-recover")
		writeExecFile(t, other, []byte("evil"))
		if err := os.Symlink(other, recExe); err != nil {
			t.Fatal(err)
		}
		gotCmdSym, gotArgsSym := WatchdogCommand(cliExe, "", []string{cliExe, wdExe})
		if gotCmdSym != wdExe || gotArgsSym != "" {
			t.Fatalf("switch ON symlink recover WatchdogCommand = (%q, %q), want fallback (%q, \"\")", gotCmdSym, gotArgsSym, wdExe)
		}
	}
}

func TestLaunchAgentRecoverGatingAndPinning(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("macOS LaunchAgent POSIX path test")
	}
	root := t.TempDir()
	appsDir := filepath.Join(root, "Applications")
	macOSDir := filepath.Join(appsDir, DefaultMacAppDirName, "Contents", "MacOS")
	if err := os.MkdirAll(macOSDir, 0o755); err != nil {
		t.Fatal(err)
	}
	a4sxBin := filepath.Join(macOSDir, "a4sx")
	recBin := filepath.Join(macOSDir, "a4sx-recover")
	writeExecFile(t, a4sxBin, []byte("cli"))
	writeExecFile(t, recBin, []byte("recover"))

	// 1) Switch OFF: unchanged [a4sx, orchestrate].
	t.Setenv(RollbackJournalEnv, "")
	gotOff := WatchdogLaunchAgentProgramArguments(a4sxBin, []string{"orchestrate"})
	wantOff := []string{a4sxBin, "orchestrate"}
	if !reflect.DeepEqual(gotOff, wantOff) {
		t.Fatalf("LaunchAgent switch OFF = %v, want %v", gotOff, wantOff)
	}

	// 2) Switch ON + a4sx-recover present: single LaunchAgent wraps a4sx-recover.
	t.Setenv(RollbackJournalEnv, "1")
	gotOn := WatchdogLaunchAgentProgramArguments(a4sxBin, []string{"orchestrate"})
	wantOn := []string{recBin, "--install-dir", macOSDir, "--watchdog", a4sxBin, "--", "orchestrate"}
	if !reflect.DeepEqual(gotOn, wantOn) {
		t.Fatalf("LaunchAgent switch ON = %v, want %v", gotOn, wantOn)
	}
	if err := ValidateLaunchAgentProgramArguments(WatchdogLaunchAgentLabel, gotOn); err != nil {
		t.Fatalf("ValidateLaunchAgentProgramArguments(wrapped): %v", err)
	}
	if _, err := BuildLaunchAgentPlistXML(LaunchAgentSpec{
		Label:            WatchdogLaunchAgentLabel,
		ProgramArguments: gotOn,
	}); err != nil {
		t.Fatalf("BuildLaunchAgentPlistXML(wrapped): %v", err)
	}

	// 3) Fail-closed pinning rejects tampered wrapper shapes.
	tamperedCases := [][]string{
		{recBin, "--install-dir", "/tmp", "--watchdog", a4sxBin, "--", "orchestrate"},
		{recBin, "--install-dir", macOSDir, "--watchdog", "/bin/sh", "--", "orchestrate"},
		{recBin, "--install-dir", macOSDir, "--watchdog", a4sxBin, "--", "orchestrate", "--evil"},
		{recBin, "--install-dir", macOSDir, "--watchdog", recBin, "--", "orchestrate"},
		{recBin, "--watchdog", a4sxBin, "--", "orchestrate"},
	}
	for _, bad := range tamperedCases {
		if err := ValidateLaunchAgentProgramArguments(WatchdogLaunchAgentLabel, bad); !errors.Is(err, ErrUnsafeLaunchAgent) {
			t.Fatalf("tampered LaunchAgent args %v: got %v, want ErrUnsafeLaunchAgent", bad, err)
		}
	}

	// 4) Switch ON + a4sx-recover absent: falls back cleanly to a4sx.
	if err := os.Remove(recBin); err != nil {
		t.Fatal(err)
	}
	gotFallback := WatchdogLaunchAgentProgramArguments(a4sxBin, []string{"orchestrate"})
	if !reflect.DeepEqual(gotFallback, wantOff) {
		t.Fatalf("LaunchAgent switch ON absent recover = %v, want %v", gotFallback, wantOff)
	}
}

func TestInstallAndUninstallWithRecoverAndSingleWatchdogTask(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")

	root := t.TempDir()
	srcDir := filepath.Join(root, "bundle-src")
	installDir := filepath.Join(root, "install")
	stateDir := filepath.Join(root, "state")
	keysDir := filepath.Join(stateDir, "a4sx", "keys")
	cellsFile := filepath.Join(stateDir, "a4sx", "cells.json")
	for _, d := range []string{srcDir, keysDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Pre-existing user keys and cells.json must remain untouched by Uninstall.
	keyFile := filepath.Join(keysDir, "cell01.key")
	if err := os.WriteFile(keyFile, []byte("secret-cell-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cellsFile, []byte(`{"cells":["cell01"]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	bins := map[string][]byte{
		ExeName():         []byte("cli-v1"),
		ProxyExeName():    []byte("proxy-v1"),
		WatchdogExeName(): []byte("watchdog-v1"),
		TrayExeName():     []byte("tray-v1"),
		RecoverExeName():  []byte("recover-v1"),
	}
	expectedHashes := make(map[string]string, len(bins))
	for name, content := range bins {
		writeExecFile(t, filepath.Join(srcDir, name), content)
		expectedHashes[name] = sha256OfBytes(content)
	}

	restoreWD := SetExpectedWatchdogSHA256ForTest(expectedHashes[WatchdogExeName()])
	defer restoreWD()

	reg := newMemReg()
	taskRunner := newMemTaskRunner()
	userID := "S-1-5-21-555-666-777-1001"

	instRes, err := Install(InstallOptions{
		InstallDir:                installDir,
		SourceExe:                 filepath.Join(srcDir, ExeName()),
		StateDir:                  stateDir,
		SkipStartMenu:             true,
		EnableAutostart:           true,
		EnableWatchdogTask:        true,
		RequireAllDesktopBinaries: true,
		ExpectedHashes:            expectedHashes,
		SourceCLIVersion:          "1.0.5",
		SourceAppVersion:          "0.2.0",
		TaskUserID:                userID,
		Reg:                       reg,
		TaskRunner:                taskRunner,
		AgyHomeDir:                filepath.Join(root, "home"),
	})
	if err != nil {
		t.Fatalf("Install with a4sx-recover and watchdog task failed: %v", err)
	}

	// Verify ZERO second scheduled task — strictly the single watchdog task wrapping a4sx-recover.
	if len(taskRunner.created) != 1 {
		t.Fatalf("expected exactly 1 scheduled task, got %d: %v", len(taskRunner.created), taskRunner.created)
	}
	taskName := instRes.Manifest.ScheduledTask
	rawXML, ok := taskRunner.created[taskName]
	if !ok {
		t.Fatalf("task %q not found in runner", taskName)
	}
	utf8XML := decodeUTF16LEWithBOM(t, rawXML)
	cmdPath, cmdArgs, _ := parseTaskExecFromXML(t, utf8XML)
	wantRec := filepath.Join(installDir, RecoverExeName())
	wantWD := filepath.Join(installDir, WatchdogExeName())
	if cmdPath != wantRec {
		t.Fatalf("task XML Command = %q, want %q", cmdPath, wantRec)
	}
	wantArgs := "--install-dir " + quoteTaskArg(installDir) + " --watchdog " + quoteTaskArg(wantWD) + " --"
	if cmdArgs != wantArgs {
		t.Fatalf("task XML Arguments = %q, want %q", cmdArgs, wantArgs)
	}

	// Run Uninstall with stand-in Reg & TaskRunner.
	unRes, err := Uninstall(UninstallOptions{
		InstallDir:  installDir,
		StateDir:    stateDir,
		KeysDir:     keysDir,
		CellsFile:   cellsFile,
		DeleteKeys:  false,
		StopProxies: func() error { return nil },
		Reg:         reg,
		TaskRunner:  taskRunner,
		AgyHomeDir:  filepath.Join(root, "home"),
	})
	if err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}

	// Verify a4sx-recover and all other installed binaries are deleted.
	for name := range bins {
		p := filepath.Join(installDir, name)
		if _, statErr := os.Lstat(p); !os.IsNotExist(statErr) {
			t.Fatalf("expected %s to be deleted on Uninstall, statErr=%v", p, statErr)
		}
	}
	if unRes.RemovedTask != taskName {
		t.Fatalf("RemovedTask = %q, want %q", unRes.RemovedTask, taskName)
	}
	if len(taskRunner.created) != 0 || len(taskRunner.deleted) != 1 || taskRunner.deleted[0] != taskName {
		t.Fatalf("expected single watchdog task %q removed cleanly, created=%v deleted=%v", taskName, taskRunner.created, taskRunner.deleted)
	}

	// Verify user keys and cells.json stay 100% untouched.
	gotKey, err := os.ReadFile(keyFile)
	if err != nil || string(gotKey) != "secret-cell-key" {
		t.Fatalf("user key file must remain untouched: got=%q err=%v", gotKey, err)
	}
	gotCells, err := os.ReadFile(cellsFile)
	if err != nil || string(gotCells) != `{"cells":["cell01"]}` {
		t.Fatalf("user cells.json must remain untouched: got=%q err=%v", gotCells, err)
	}
}

// TestDesktopInstallPre4016CompatAndRecoverUninstall verifies that desktop-install.json written
// when a4sx-recover[.exe] is installed is cleanly accepted by a faithful simulation of the
// pre-#4016 decoder and scope validator (no DisallowUnknownFields, strict trailing-token EOF
// check, proxy-only extra_files allowlist, 4-binary file_hashes allowlist), and that Uninstall
// cleanly removes a4sx-recover[.exe] both via RecoverFile and via canonical filename fallback
// while refusing symlinks.
func TestDesktopInstallPre4016CompatAndRecoverUninstall(t *testing.T) {
	// Faithful simulation of the exact pre-#4016 DesktopInstall decoder
	// and ValidateDesktopInstallScope allowlist.
	type pre4016DesktopInstall struct {
		V          int               `json:"v"`
		CLIVersion string            `json:"cli_version,omitempty"`
		AppVersion string            `json:"app_version,omitempty"`
		FileHashes map[string]string `json:"file_hashes,omitempty"`
		ExtraFiles []string          `json:"extra_files,omitempty"`
	}
	parseAndValidatePre4016 := func(raw []byte, installDir string) (*pre4016DesktopInstall, error) {
		var d pre4016DesktopInstall
		// Pre-#4016 ReadDesktopInstall intentionally omits DisallowUnknownFields so newer
		// builds can add top-level fields while older builds still read known fields.
		dec := json.NewDecoder(bytes.NewReader(raw))
		if err := dec.Decode(&d); err != nil {
			return nil, err
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return nil, ErrManifestInvalid
		}
		if d.V != DesktopInstallVersion {
			return nil, ErrManifestInvalid
		}
		absInstall, err := filepath.Abs(installDir)
		if err != nil {
			return nil, ErrManifestInvalid
		}
		wantProxyExe := filepath.Join(absInstall, ProxyExeName())
		for _, f := range d.ExtraFiles {
			if !sameCleanPath(f, wantProxyExe) {
				return nil, errors.New("pre-#4016 extra_file outside allowlist: " + f)
			}
		}
		for name, digest := range d.FileHashes {
			allowed4 := name == ExeName() || name == ProxyExeName() || name == TrayExeName() || name == WatchdogExeName()
			if runtime.GOOS == "windows" {
				allowed4 = strings.EqualFold(name, ExeName()) ||
					strings.EqualFold(name, ProxyExeName()) ||
					strings.EqualFold(name, TrayExeName()) ||
					strings.EqualFold(name, WatchdogExeName())
			}
			if !allowed4 || !isValidLowerHexSHA256(digest) {
				return nil, errors.New("pre-#4016 file_hash invalid: " + name)
			}
		}
		return &d, nil
	}

	root := t.TempDir()
	srcDir := filepath.Join(root, "bundle-src")
	installDir := filepath.Join(root, "install")
	stateDir := filepath.Join(root, "state")
	for _, d := range []string{srcDir, stateDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	bins := map[string][]byte{
		ExeName():         []byte("cli-compat-v1"),
		ProxyExeName():    []byte("proxy-compat-v1"),
		WatchdogExeName(): []byte("watchdog-compat-v1"),
		TrayExeName():     []byte("tray-compat-v1"),
		RecoverExeName():  []byte("recover-compat-v1"),
	}
	expectedHashes := make(map[string]string, len(bins))
	for name, content := range bins {
		writeExecFile(t, filepath.Join(srcDir, name), content)
		expectedHashes[name] = sha256OfBytes(content)
	}
	restoreWD := SetExpectedWatchdogSHA256ForTest(expectedHashes[WatchdogExeName()])
	defer restoreWD()

	instRes, err := Install(InstallOptions{
		InstallDir:                installDir,
		SourceExe:                 filepath.Join(srcDir, ExeName()),
		StateDir:                  stateDir,
		SkipStartMenu:             true,
		RequireAllDesktopBinaries: true,
		ExpectedHashes:            expectedHashes,
		SourceCLIVersion:          "1.0.5",
		SourceAppVersion:          "0.2.0",
		AgyHomeDir:                filepath.Join(root, "home"),
	})
	if err != nil {
		t.Fatalf("Install with a4sx-recover failed: %v", err)
	}

	rawDesktop, err := os.ReadFile(instRes.DesktopInstallPath)
	if err != nil {
		t.Fatalf("read desktop-install.json: %v", err)
	}

	// 1) Pre-#4016 decoder + scope validator MUST cleanly accept desktop-install.json.
	preD, err := parseAndValidatePre4016(rawDesktop, installDir)
	if err != nil {
		t.Fatalf("pre-#4016 decoder rejected desktop-install.json: %v\nraw:\n%s", err, rawDesktop)
	}
	if preD.CLIVersion != "1.0.5" || preD.AppVersion != "0.2.0" {
		t.Fatalf("pre-#4016 versions = (%q, %q), want (1.0.5, 0.2.0)", preD.CLIVersion, preD.AppVersion)
	}
	wantProxy := filepath.Join(installDir, ProxyExeName())
	if len(preD.ExtraFiles) != 1 || !sameCleanPath(preD.ExtraFiles[0], wantProxy) {
		t.Fatalf("pre-#4016 ExtraFiles = %v, want [%s]", preD.ExtraFiles, wantProxy)
	}
	if len(preD.FileHashes) != 4 {
		t.Fatalf("pre-#4016 FileHashes count = %d, want 4 (%v)", len(preD.FileHashes), preD.FileHashes)
	}

	// 2) Current ValidateDesktopInstallScope enforces RecoverFile/RecoverSHA256 and keeps
	// a4sx-recover out of ExtraFiles/FileHashes.
	wantRecover := filepath.Join(installDir, RecoverExeName())
	if err := ValidateDesktopInstallScope(&DesktopInstall{
		V:          DesktopInstallVersion,
		ExtraFiles: []string{wantRecover},
	}, installDir); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("ExtraFiles containing a4sx-recover: got %v, want ErrManifestInvalid", err)
	}
	if err := ValidateDesktopInstallScope(&DesktopInstall{
		V:          DesktopInstallVersion,
		FileHashes: map[string]string{RecoverExeName(): expectedHashes[RecoverExeName()]},
	}, installDir); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("FileHashes containing a4sx-recover: got %v, want ErrManifestInvalid", err)
	}
	if err := ValidateDesktopInstallScope(&DesktopInstall{
		V:           DesktopInstallVersion,
		RecoverFile: filepath.Join(root, RecoverExeName()),
	}, installDir); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("out-of-dir RecoverFile: got %v, want ErrManifestInvalid", err)
	}
	if err := ValidateDesktopInstallScope(&DesktopInstall{
		V:             DesktopInstallVersion,
		RecoverFile:   wantRecover,
		RecoverSHA256: "not-a-sha256",
	}, installDir); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("invalid RecoverSHA256: got %v, want ErrManifestInvalid", err)
	}

	// 3) Uninstall cleanly removes a4sx-recover[.exe] via RecoverFile.
	if _, err := Uninstall(UninstallOptions{
		InstallDir:  installDir,
		StateDir:    stateDir,
		StopProxies: func() error { return nil },
		Reg:         newMemReg(),
		TaskRunner:  newMemTaskRunner(),
		AgyHomeDir:  filepath.Join(root, "home"),
	}); err != nil {
		t.Fatalf("Uninstall (RecoverFile) failed: %v", err)
	}
	if _, err := os.Lstat(wantRecover); !os.IsNotExist(err) {
		t.Fatalf("expected %s deleted via RecoverFile, statErr=%v", wantRecover, err)
	}

	// 4) Uninstall ALSO removes a4sx-recover[.exe] via canonical filename fallback when
	// desktop-install.json omits recover_file (e.g. rewritten by an older build).
	installDir2 := filepath.Join(root, "install-fallback")
	if _, err := Install(InstallOptions{
		InstallDir:                installDir2,
		SourceExe:                 filepath.Join(srcDir, ExeName()),
		StateDir:                  stateDir,
		SkipStartMenu:             true,
		RequireAllDesktopBinaries: true,
		ExpectedHashes:            expectedHashes,
		SourceCLIVersion:          "1.0.5",
		SourceAppVersion:          "0.2.0",
		AgyHomeDir:                filepath.Join(root, "home"),
	}); err != nil {
		t.Fatalf("second Install failed: %v", err)
	}
	// Strip recover_file / recover_sha256 from desktop-install.json to simulate a pre-#4016 rewrite.
	desktopPath2 := filepath.Join(installDir2, DesktopInstallFileName)
	d2, err := ReadDesktopInstall(desktopPath2)
	if err != nil {
		t.Fatalf("ReadDesktopInstall 2: %v", err)
	}
	d2.RecoverFile = ""
	d2.RecoverSHA256 = ""
	if err := WriteDesktopInstall(desktopPath2, d2); err != nil {
		t.Fatalf("WriteDesktopInstall stripped: %v", err)
	}
	wantRecover2 := filepath.Join(installDir2, RecoverExeName())
	if _, err := Uninstall(UninstallOptions{
		InstallDir:  installDir2,
		StateDir:    stateDir,
		StopProxies: func() error { return nil },
		Reg:         newMemReg(),
		TaskRunner:  newMemTaskRunner(),
		AgyHomeDir:  filepath.Join(root, "home"),
	}); err != nil {
		t.Fatalf("Uninstall (canonical fallback) failed: %v", err)
	}
	if _, err := os.Lstat(wantRecover2); !os.IsNotExist(err) {
		t.Fatalf("expected %s deleted via canonical filename fallback, statErr=%v", wantRecover2, err)
	}

	// 5) Symlinked a4sx-recover in installDir is refused during Uninstall (Unix).
	if runtime.GOOS != "windows" {
		installDir3 := filepath.Join(root, "install-symlink")
		if _, err := Install(InstallOptions{
			InstallDir:                installDir3,
			SourceExe:                 filepath.Join(srcDir, ExeName()),
			StateDir:                  stateDir,
			SkipStartMenu:             true,
			RequireAllDesktopBinaries: true,
			ExpectedHashes:            expectedHashes,
			SourceCLIVersion:          "1.0.5",
			SourceAppVersion:          "0.2.0",
			AgyHomeDir:                filepath.Join(root, "home"),
		}); err != nil {
			t.Fatalf("third Install failed: %v", err)
		}
		victim := filepath.Join(root, "victim-outside")
		writeExecFile(t, victim, []byte("do-not-delete"))
		recPath3 := filepath.Join(installDir3, RecoverExeName())
		if err := os.Remove(recPath3); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, recPath3); err != nil {
			t.Fatal(err)
		}
		if _, err := Uninstall(UninstallOptions{
			InstallDir:  installDir3,
			StateDir:    stateDir,
			StopProxies: func() error { return nil },
			Reg:         newMemReg(),
			TaskRunner:  newMemTaskRunner(),
			AgyHomeDir:  filepath.Join(root, "home"),
		}); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("Uninstall with symlinked a4sx-recover: got %v, want ErrUnsafePath", err)
		}
		if _, err := os.Stat(victim); err != nil {
			t.Fatalf("symlink target was touched/deleted: %v", err)
		}
	}
}
