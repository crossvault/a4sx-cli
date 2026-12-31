//go:build windows

package pf

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestRotateFileAtomicAndRejectsNonRegular(t *testing.T) {
	t.Run("locked_dst_stays_intact_on_failure", func(t *testing.T) {
		d := t.TempDir()
		src := filepath.Join(d, "new.log")
		dst := filepath.Join(d, "old.log")
		if err := os.WriteFile(src, []byte("new-content\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte("keep-me\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		dp, err := windows.UTF16PtrFromString(dst)
		if err != nil {
			t.Fatal(err)
		}
		// Hold dst open with FILE_SHARE_READ only (no write, no delete).
		h, err := windows.CreateFile(dp, windows.GENERIC_READ, windows.FILE_SHARE_READ,
			nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(h)

		if err := RotateFile(src, dst); err == nil {
			t.Fatal("expected RotateFile to fail while dst is locked without write/delete share")
		}
		_ = windows.CloseHandle(h)
		got, err := os.ReadFile(dst)
		if err != nil || string(got) != "keep-me\n" {
			t.Fatalf("dst was altered/deleted on failed RotateFile: got=%q err=%v", string(got), err)
		}
	})

	t.Run("missing_src_preserves_dst", func(t *testing.T) {
		d := t.TempDir()
		src := filepath.Join(d, "missing.log")
		dst := filepath.Join(d, "old.log")
		if err := os.WriteFile(dst, []byte("keep-me\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := RotateFile(src, dst); err == nil {
			t.Fatal("expected RotateFile to fail when src is missing")
		}
		got, err := os.ReadFile(dst)
		if err != nil || string(got) != "keep-me\n" {
			t.Fatalf("dst was deleted/altered when src was missing: got=%q err=%v", string(got), err)
		}
	})

	t.Run("rejects_directory_src", func(t *testing.T) {
		d := t.TempDir()
		srcDir := filepath.Join(d, "dir")
		dst := filepath.Join(d, "dst.log")
		if err := os.Mkdir(srcDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte("keep-me\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := RotateFile(srcDir, dst); err == nil {
			t.Fatal("expected RotateFile to reject directory src")
		}
		got, err := os.ReadFile(dst)
		if err != nil || string(got) != "keep-me\n" {
			t.Fatalf("dst altered when src was directory: got=%q err=%v", string(got), err)
		}
	})

	t.Run("rejects_symlink_src", func(t *testing.T) {
		d := t.TempDir()
		target := filepath.Join(d, "target.log")
		link := filepath.Join(d, "link.log")
		dst := filepath.Join(d, "dst.log")
		if err := os.WriteFile(target, []byte("secret\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte("keep-me\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("os.Symlink unavailable: %v", err)
		}
		if err := RotateFile(link, dst); err == nil {
			t.Fatal("expected RotateFile to reject symlink src")
		}
		got, err := os.ReadFile(dst)
		if err != nil || string(got) != "keep-me\n" {
			t.Fatalf("dst altered when src was symlink: got=%q err=%v", string(got), err)
		}
	})

	t.Run("replaces_existing_regular_file", func(t *testing.T) {
		d := t.TempDir()
		src := filepath.Join(d, "new.log")
		dst := filepath.Join(d, "old.log")
		if err := os.WriteFile(src, []byte("fresh\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte("stale\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := RotateFile(src, dst); err != nil {
			t.Fatalf("RotateFile failed: %v", err)
		}
		got, err := os.ReadFile(dst)
		if err != nil || string(got) != "fresh\n" {
			t.Fatalf("dst content = %q, err=%v, want %q", string(got), err, "fresh\n")
		}
	})
}
