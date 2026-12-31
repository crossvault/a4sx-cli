//go:build windows

package pf

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// Replace renames over a file another handle still holds open (OpenNoFollow opens with delete sharing), where a
// plain os.Rename (MoveFileEx) is refused with ERROR_ACCESS_DENIED.
func TestReplaceOverAnOpenFile(t *testing.T) {
	d := t.TempDir()
	dst, src := filepath.Join(d, "log"), filepath.Join(d, "log.tmp")
	held, err := OpenNoFollow(dst, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	_, _ = held.WriteString("old\n")
	if err := os.WriteFile(src, []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Replace(src, dst); err != nil {
		t.Fatalf("Replace over an open file: %v", err)
	}
	b, err := os.ReadFile(dst)
	if err != nil || string(b) != "new\n" {
		t.Fatalf("dst = %q, %v", b, err)
	}
	if _, err := os.Lstat(src); !os.IsNotExist(err) {
		t.Fatalf("src still there: %v", err)
	}
}

// Replace retries for up to 2 s when another process (such as Python open()) holds dst open without FILE_SHARE_DELETE,
// where MoveFileEx returns ERROR_SHARING_VIOLATION or ERROR_ACCESS_DENIED until the reader closes its handle.
func TestReplaceRetriesWhileReaderWithoutDeleteSharingCloses(t *testing.T) {
	d := t.TempDir()
	dst, src := filepath.Join(d, "state.json"), filepath.Join(d, "state.json.tmp")
	if err := os.WriteFile(dst, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wp, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		t.Fatal(err)
	}
	// FILE_SHARE_READ|FILE_SHARE_WRITE without FILE_SHARE_DELETE matches Python's open() on Windows.
	h, err := windows.CreateFile(wp, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	done := make(chan struct{})
	go func() {
		time.Sleep(150 * time.Millisecond)
		_ = windows.CloseHandle(h)
		close(done)
	}()
	defer func() { <-done }()

	if err := Replace(src, dst); err != nil {
		t.Fatalf("Replace should retry until reader closes handle, got: %v", err)
	}
	b, err := os.ReadFile(dst)
	if err != nil || string(b) != "new\n" {
		t.Fatalf("dst = %q, %v", b, err)
	}
}

// Replace retries when an external scanner (e.g. Windows Defender) briefly holds src open without FILE_SHARE_DELETE,
// where MoveFileEx returns ERROR_SHARING_VIOLATION (32) rather than ERROR_ACCESS_DENIED (5).
func TestReplaceRetriesOnSrcSharingViolation(t *testing.T) {
	d := t.TempDir()
	dst, src := filepath.Join(d, "state.json"), filepath.Join(d, "state.json.tmp")
	if err := os.WriteFile(dst, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wp, err := windows.UTF16PtrFromString(src)
	if err != nil {
		t.Fatal(err)
	}
	// FILE_SHARE_READ only (no FILE_SHARE_DELETE), as AV/indexers open a freshly written .tmp file.
	h, err := windows.CreateFile(wp, windows.GENERIC_READ,
		windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	done := make(chan struct{})
	go func() {
		time.Sleep(150 * time.Millisecond)
		_ = windows.CloseHandle(h)
		close(done)
	}()
	defer func() { <-done }()

	if err := Replace(src, dst); err != nil {
		t.Fatalf("Replace should retry ERROR_SHARING_VIOLATION on src, got: %v", err)
	}
	b, err := os.ReadFile(dst)
	if err != nil || string(b) != "new\n" {
		t.Fatalf("dst = %q, %v", b, err)
	}
}

func TestIsTransientReplaceStateErr(t *testing.T) {
	for _, err := range []error{
		windows.ERROR_ACCESS_DENIED,
		windows.ERROR_SHARING_VIOLATION,
		windows.ERROR_LOCK_VIOLATION,
	} {
		if !isTransientReplaceStateErr(err) {
			t.Fatalf("expected %v to be transient", err)
		}
	}
	if isTransientReplaceStateErr(windows.ERROR_FILE_NOT_FOUND) {
		t.Fatal("ERROR_FILE_NOT_FOUND must not be transient")
	}
}

func TestReplacePrivateStateRetriesBriefExclusiveHold(t *testing.T) {
	d := t.TempDir()
	dst, src := filepath.Join(d, "state.json"), filepath.Join(d, "state.json.tmp")
	if err := os.WriteFile(dst, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p16, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		t.Fatal(err)
	}
	// Hold dst without FILE_SHARE_DELETE (shareMode=0) so ReplacePrivateState encounters ERROR_SHARING_VIOLATION
	// until the holder closes it.
	h, err := windows.CreateFile(p16, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("CreateFile exclusive: %v", err)
	}
	done := make(chan struct{})
	go func() {
		time.Sleep(150 * time.Millisecond)
		_ = windows.CloseHandle(h)
		close(done)
	}()
	if err := ReplacePrivateState(src, dst); err != nil {
		<-done
		t.Fatalf("ReplacePrivateState while briefly held: %v", err)
	}
	<-done
	b, err := os.ReadFile(dst)
	if err != nil || string(b) != "new\n" {
		t.Fatalf("dst = %q, %v", b, err)
	}
}

func TestReplacePrivateStateRetriesPosixRenameWithDeleteSharingHolder(t *testing.T) {
	d := t.TempDir()
	dst, src := filepath.Join(d, "state.json"), filepath.Join(d, "state.json.tmp")
	if err := os.WriteFile(dst, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Long-lived reader with FILE_SHARE_DELETE: plain os.Rename fails while open, posixRename succeeds.
	heldDelete, err := OpenNoFollow(dst, os.O_RDONLY, 0o600)
	if err != nil {
		t.Fatalf("OpenNoFollow: %v", err)
	}
	defer heldDelete.Close()

	p16, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		t.Fatal(err)
	}
	// Brief reader without FILE_SHARE_DELETE: blocks the initial posixRename attempt at t=0.
	h, err := windows.CreateFile(p16, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("CreateFile without delete share: %v", err)
	}
	done := make(chan struct{})
	go func() {
		time.Sleep(150 * time.Millisecond)
		_ = windows.CloseHandle(h)
		close(done)
	}()
	defer func() { <-done }()

	if err := ReplacePrivateState(src, dst); err != nil {
		t.Fatalf("ReplacePrivateState should retry posixRename once non-delete-share holder closes: %v", err)
	}
	b, err := os.ReadFile(dst)
	if err != nil || string(b) != "new\n" {
		t.Fatalf("dst = %q, %v", b, err)
	}
}
