//go:build windows

package install

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// holdReadNoDelete opens path with FILE_SHARE_READ (no FILE_SHARE_DELETE), simulating
// an antivirus scanner or indexer momentarily inspecting a file during install/update.
func holdReadNoDelete(t *testing.T, path string, hold time.Duration) <-chan struct{} {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		t.Fatalf("open %s with FILE_SHARE_READ: %v", path, err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(hold)
		_ = windows.CloseHandle(h)
	}()
	return done
}

func TestWriteManifestRetriesOnTransientSharingViolation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ManifestFileName)
	initial := &Manifest{
		V:           ManifestVersion,
		InstalledAt: "2026-12-25T00:00:00Z",
		InstallDir:  dir,
		ExePath:     filepath.Join(dir, ExeName()),
		Files:       []string{filepath.Join(dir, ExeName())},
	}
	if err := WriteManifest(path, initial); err != nil {
		t.Fatal(err)
	}
	done := holdReadNoDelete(t, path, 250*time.Millisecond)
	defer func() { <-done }()

	updated := *initial
	updated.InstalledAt = "2026-12-25T01:00:00Z"
	if err := WriteManifest(path, &updated); err != nil {
		t.Fatalf("WriteManifest failed under transient FILE_SHARE_READ hold: %v", err)
	}
	got, err := ReadManifest(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.InstalledAt != updated.InstalledAt {
		t.Fatalf("InstalledAt = %q, want %q", got.InstalledAt, updated.InstalledAt)
	}
}

func TestWriteDesktopInstallRetriesOnTransientSharingViolation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, DesktopInstallFileName)
	initial := &DesktopInstall{
		V:          DesktopInstallVersion,
		AppVersion: "1.0.0",
	}
	if err := WriteDesktopInstall(path, initial); err != nil {
		t.Fatal(err)
	}
	done := holdReadNoDelete(t, path, 250*time.Millisecond)
	defer func() { <-done }()

	updated := *initial
	updated.AppVersion = "1.0.1"
	if err := WriteDesktopInstall(path, &updated); err != nil {
		t.Fatalf("WriteDesktopInstall failed under transient FILE_SHARE_READ hold: %v", err)
	}
	got, err := ReadDesktopInstall(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.AppVersion != "1.0.1" {
		t.Fatalf("AppVersion = %q, want 1.0.1", got.AppVersion)
	}
}

func TestWriteRawFileAtomicRetriesOnTransientSharingViolation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rollback.json")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := holdReadNoDelete(t, path, 250*time.Millisecond)
	defer func() { <-done }()

	if err := writeRawFileAtomic(path, []byte("new\n")); err != nil {
		t.Fatalf("writeRawFileAtomic failed under transient FILE_SHARE_READ hold: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new\n" {
		t.Fatalf("got %q, want %q", got, "new\n")
	}
}

func TestReplaceStagedFileRetriesOnTransientSharingViolation(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "desktop.zip")
	tmp := filepath.Join(dir, ".desktop-update-test.part")
	if err := os.WriteFile(dst, []byte("old-zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmp, []byte("new-zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := holdReadNoDelete(t, dst, 250*time.Millisecond)
	defer func() { <-done }()

	if err := replaceStagedFile(tmp, dst); err != nil {
		t.Fatalf("replaceStagedFile failed under transient FILE_SHARE_READ hold: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new-zip" {
		t.Fatalf("got %q, want %q", got, "new-zip")
	}
}
