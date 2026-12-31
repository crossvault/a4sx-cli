//go:build windows

package install

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestDesktopWindowsLockedHelperProcess(t *testing.T) {
	if os.Getenv("A4SX_TEST_LOCKED_EXE_HELPER") != "1" {
		return
	}
	_, _ = io.ReadAll(os.Stdin)
	os.Exit(0)
}

func TestApplyDesktopWindowsLockedRunningExeSwapAndCleanup(t *testing.T) {
	root := t.TempDir()
	targetDir := filepath.Join(root, "native")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	selfBytes, err := os.ReadFile(selfExe)
	if err != nil {
		t.Fatalf("read test exe: %v", err)
	}
	meshExe := filepath.Join(targetDir, "a4sx-mesh.exe")
	if err := os.WriteFile(meshExe, selfBytes, 0o700); err != nil {
		t.Fatalf("write meshExe: %v", err)
	}
	for _, name := range []string{"a4sx.exe", "a4sx-ipc-proxy.exe"} {
		if err := os.WriteFile(filepath.Join(targetDir, name), []byte("old-"+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Start the copied PE executable so the Windows kernel holds a real SEC_IMAGE lock:
	// os.Rename(meshExe, meshExe.old.<hex>) succeeds while os.Remove(meshExe.old.<hex>)
	// fails with ERROR_ACCESS_DENIED until the process exits.
	cmd := exec.Command(meshExe, "-test.run=^TestDesktopWindowsLockedHelperProcess$")
	cmd.Env = append(os.Environ(), "A4SX_TEST_LOCKED_EXE_HELPER=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start locked helper exe: %v", err)
	}
	stopped := false
	stopHelper := func() {
		if stopped {
			return
		}
		stopped = true
		_ = stdin.Close()
		_ = cmd.Wait()
	}
	defer stopHelper()

	zipBytes := makeValidWindowsDesktopZip(t, "0.1.3-beta")
	zipPath := writeTempArchive(t, "win-locked.zip", zipBytes)

	res, err := ApplyDesktopWindows(DesktopApplyOptions{
		ArchivePath:    zipPath,
		TargetPath:     targetDir,
		ExpectedSHA256: desktopSHA256HexBytes(zipBytes),
		ExpectedSize:   int64(len(zipBytes)),
	})
	if err != nil {
		t.Fatalf("ApplyDesktopWindows on running exe failed: %v", err)
	}
	if res.RelaunchPath != meshExe {
		t.Fatalf("RelaunchPath = %q, want %q", res.RelaunchPath, meshExe)
	}
	gotNew, err := os.ReadFile(meshExe)
	if err != nil || string(gotNew) != "mesh-0.1.3-beta" {
		t.Fatalf("updated meshExe = (%q, %v)", string(gotNew), err)
	}
	if len(res.BackupPaths) != 1 || !strings.HasPrefix(filepath.Base(res.BackupPaths[0]), "a4sx-mesh.exe.old.") {
		t.Fatalf("expected 1 retained locked backup for running a4sx-mesh.exe, got %v", res.BackupPaths)
	}

	stopHelper()

	if err := CleanupDesktopOldFiles(targetDir); err != nil {
		t.Fatalf("CleanupDesktopOldFiles: %v", err)
	}
	ents, err := os.ReadDir(targetDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.Contains(e.Name(), ".old.") {
			t.Fatalf("leftover .old file after cleanup: %s", e.Name())
		}
	}
}

func TestApplyDesktopWindowsRefusesTargetAndParentJunction(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	zipBytes := makeValidWindowsDesktopZip(t, "0.1.3-beta")
	zipPath := writeTempArchive(t, "win-junc.zip", zipBytes)

	sysDir, err := windows.GetSystemDirectory()
	if err != nil || sysDir == "" {
		sysDir = `C:\Windows\System32`
	}
	cmdExe := filepath.Join(sysDir, "cmd.exe")

	makeJunction := func(t *testing.T, link, target string) {
		t.Helper()
		cmd := exec.Command(cmdExe, "/c", "mklink", "/J", link, target)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("mklink /J %q %q failed: %v (%s)", link, target, err, string(out))
		}
	}

	t.Run("target_dir_is_junction", func(t *testing.T) {
		juncTarget := filepath.Join(root, "junc-target")
		makeJunction(t, juncTarget, realDir)
		_, err := ApplyDesktopWindows(DesktopApplyOptions{
			ArchivePath:    zipPath,
			TargetPath:     juncTarget,
			ExpectedSHA256: desktopSHA256HexBytes(zipBytes),
			ExpectedSize:   int64(len(zipBytes)),
		})
		if !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrUnsafePath for junction targetDir, got %v", err)
		}
	})

	t.Run("parent_dir_is_junction", func(t *testing.T) {
		juncParent := filepath.Join(root, "junc-parent")
		makeJunction(t, juncParent, realDir)
		childTarget := filepath.Join(juncParent, "native")
		_, err := ApplyDesktopWindows(DesktopApplyOptions{
			ArchivePath:    zipPath,
			TargetPath:     childTarget,
			ExpectedSHA256: desktopSHA256HexBytes(zipBytes),
			ExpectedSize:   int64(len(zipBytes)),
		})
		if !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrUnsafePath for junction parentDir, got %v", err)
		}
	})
}
