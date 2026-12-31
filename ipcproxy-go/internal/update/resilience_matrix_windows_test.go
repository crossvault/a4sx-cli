//go:build windows

package update

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestResilienceWindowsLockedAndReadOnlyTarget verifies ReplaceAndVerify returns an
// honest error without panicking or corrupting the original binary when the target is
// exclusively locked or read-only on Windows.
func TestResilienceWindowsLockedAndReadOnlyTarget(t *testing.T) {
	t.Run("exclusively_locked_target_fails_cleanly_and_leaves_original_intact", func(t *testing.T) {
		f := newTestFixture(t)
		stagedBytes := []byte("new-a4sx-binary-v1.0.6")
		staged := filepath.Join(f.installDir, "staged-a4sx")
		if err := os.WriteFile(staged, stagedBytes, 0o755); err != nil {
			t.Fatal(err)
		}

		// Hold target open with shareMode=0 (no read/write/delete sharing).
		up, err := windows.UTF16PtrFromString(f.exePath)
		if err != nil {
			t.Fatal(err)
		}
		h, err := windows.CreateFile(
			up,
			windows.GENERIC_READ,
			0,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_ATTRIBUTE_NORMAL,
			0,
		)
		if err != nil {
			t.Fatalf("CreateFile exclusive lock: %v", err)
		}
		closed := false
		closeLock := func() {
			if !closed {
				closed = true
				_ = windows.CloseHandle(h)
			}
		}
		t.Cleanup(closeLock)

		if _, err := ReplaceAndVerify(f.exePath, staged, func(context.Context, string) error { return nil }, 2*time.Second); err == nil {
			t.Fatal("expected error replacing exclusively locked target exe, got nil")
		}
		closeLock()

		assertOrigExeIntact(t, f.exePath, f.origBytes)
		gotStaged, err := os.ReadFile(staged)
		if err != nil || !bytes.Equal(gotStaged, stagedBytes) {
			t.Fatalf("staged binary lost/corrupted on locked failure: err=%v got=%q", err, gotStaged)
		}
	})

	t.Run("readonly_target_attribute_no_panic_and_consistent_state", func(t *testing.T) {
		f := newTestFixture(t)
		stagedBytes := []byte("new-a4sx-binary-v1.0.6")
		staged := filepath.Join(f.installDir, "staged-a4sx")
		if err := os.WriteFile(staged, stagedBytes, 0o755); err != nil {
			t.Fatal(err)
		}

		up, err := windows.UTF16PtrFromString(f.exePath)
		if err != nil {
			t.Fatal(err)
		}
		attrs, err := windows.GetFileAttributes(up)
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetFileAttributes(up, attrs|windows.FILE_ATTRIBUTE_READONLY); err != nil {
			t.Fatalf("set readonly: %v", err)
		}
		t.Cleanup(func() {
			_ = windows.SetFileAttributes(up, attrs)
			if prev, pErr := windows.UTF16PtrFromString(f.exePath + prevSuffix); pErr == nil {
				if pa, aErr := windows.GetFileAttributes(prev); aErr == nil {
					_ = windows.SetFileAttributes(prev, pa&^windows.FILE_ATTRIBUTE_READONLY)
				}
			}
		})

		_, rErr := ReplaceAndVerify(f.exePath, staged, func(context.Context, string) error { return nil }, 2*time.Second)
		got, err := os.ReadFile(f.exePath)
		if err != nil {
			t.Fatalf("target unreadable after read-only ReplaceAndVerify (err=%v): %v", rErr, err)
		}
		if rErr != nil {
			if !bytes.Equal(got, f.origBytes) {
				t.Fatalf("read-only target corrupted on error %v: got %q", rErr, got)
			}
			return
		}
		// NTFS allows renaming a read-only file aside; verify swap succeeded cleanly with intact backup.
		if !bytes.Equal(got, stagedBytes) {
			t.Fatalf("expected staged bytes after successful rename, got %q", got)
		}
		prevBytes, err := os.ReadFile(f.exePath + prevSuffix)
		if err != nil || !bytes.Equal(prevBytes, f.origBytes) {
			t.Fatalf("original backup mismatch after rename: err=%v got=%q", err, prevBytes)
		}
	})
}
