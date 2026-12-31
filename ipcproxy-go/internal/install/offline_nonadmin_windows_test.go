//go:build windows

package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultWindowsPathsArePerUserNonAdmin(t *testing.T) {
	root := t.TempDir()
	fakeLocal := filepath.Join(root, "LocalAppData")
	fakeRoaming := filepath.Join(root, "RoamingAppData")
	t.Setenv("LOCALAPPDATA", fakeLocal)
	t.Setenv("APPDATA", fakeRoaming)

	installDir, err := DefaultInstallDir()
	if err != nil {
		t.Fatalf("DefaultInstallDir: %v", err)
	}
	startMenuDir, err := DefaultStartMenuDir()
	if err != nil {
		t.Fatalf("DefaultStartMenuDir: %v", err)
	}

	for name, got := range map[string]string{
		"DefaultInstallDir":   installDir,
		"DefaultStartMenuDir": startMenuDir,
	} {
		low := strings.ToLower(got)
		if strings.Contains(low, "program files") || strings.Contains(low, "programdata") {
			t.Fatalf("%s points at system/admin path: %q", name, got)
		}
	}
	if !strings.HasPrefix(strings.ToLower(installDir), strings.ToLower(fakeLocal)) {
		t.Fatalf("DefaultInstallDir = %q, want under %q", installDir, fakeLocal)
	}
	if !strings.HasPrefix(strings.ToLower(startMenuDir), strings.ToLower(fakeRoaming)) {
		t.Fatalf("DefaultStartMenuDir = %q, want under %q", startMenuDir, fakeRoaming)
	}
}

func TestWinTaskRunnerXMLTempDirPrefersLocalAppDataOverSharedTemp(t *testing.T) {
	root := t.TempDir()
	fakeLocal := filepath.Join(root, "UserLocalAppData")
	fakeSharedTemp := filepath.Join(root, "SharedTemp")
	if err := os.MkdirAll(fakeSharedTemp, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LOCALAPPDATA", fakeLocal)
	t.Setenv("TEMP", fakeSharedTemp)
	t.Setenv("TMP", fakeSharedTemp)

	var seenXMLPath string
	userID := "S-1-5-21-1-2-3-1001"
	taskName, err := WatchdogTaskNameForUser(userID)
	if err != nil {
		t.Fatalf("WatchdogTaskNameForUser: %v", err)
	}

	runner := &winTaskRunner{
		execFn: func(_ string, args ...string) ([]byte, error) {
			if len(args) >= 6 && args[0] == "/Create" && args[3] == "/XML" {
				seenXMLPath = args[4]
				assertProtectedPrivateDACL(t, seenXMLPath)
			}
			return []byte("SUCCESS"), nil
		},
	}

	xmlBytes := []byte{0xFF, 0xFE, '<', 0, 'T', 0, '/', 0, '>', 0}
	if err := runner.CreateFromXML(taskName, xmlBytes); err != nil {
		t.Fatalf("CreateFromXML: %v", err)
	}
	wantPrefix := filepath.Join(fakeLocal, "a4sx", "task")
	if !strings.HasPrefix(strings.ToLower(seenXMLPath), strings.ToLower(wantPrefix)) {
		t.Fatalf("temp XML path = %q, want under %q (not shared TEMP %q)", seenXMLPath, wantPrefix, fakeSharedTemp)
	}
	if _, err := os.Stat(seenXMLPath); !os.IsNotExist(err) {
		t.Fatalf("temp XML was not cleaned up: %q (err=%v)", seenXMLPath, err)
	}
	// Shared TEMP must remain untouched.
	entries, err := os.ReadDir(fakeSharedTemp)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected shared TEMP untouched, found %v", entries)
	}
}
