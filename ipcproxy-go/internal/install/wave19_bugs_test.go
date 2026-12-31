package install

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestBuildDesktopFilesJournalEntriesPinsMainCaseInsensitiveOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows case-insensitive filename test")
	}
	liveDir := t.TempDir()
	stageDir := t.TempDir()

	helperName := "a4sx-watchdog.exe"
	mainDiskName := "A4SX-Mesh.exe"
	mainWant := "a4sx-mesh.exe"

	for _, name := range []string{helperName, mainDiskName} {
		if err := os.WriteFile(filepath.Join(liveDir, name), []byte("old-"+name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stageDir, name), []byte("new-"+name), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	entries, err := buildDesktopFilesJournalEntries(
		stageDir,
		[]string{helperName, mainDiskName},
		[]string{filepath.Join(liveDir, helperName), filepath.Join(liveDir, mainDiskName)},
		mainWant,
		"0123456789abcdef",
	)
	if err != nil {
		t.Fatalf("buildDesktopFilesJournalEntries: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	if entries[0].RelPath != mainDiskName {
		t.Fatalf("expected main exe %q pinned at index 0, got %q", mainDiskName, entries[0].RelPath)
	}
}
