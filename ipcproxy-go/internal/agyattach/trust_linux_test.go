//go:build linux

package agyattach

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func writeFakeELF(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	// Minimal 64-byte ELF header stub.
	elf := make([]byte, 64)
	copy(elf, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	if err := os.WriteFile(path, elf, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxVerifierAcceptsValidELFInsideRoot(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "resources", "bin", "language_server_linux_x64")
	writeFakeELF(t, bin, 0o755)

	v := &Verifier{InstallRoot: root}
	tr, err := v.Verify(bin)
	if err != nil {
		t.Fatalf("Verify valid Linux ELF failed: %v", err)
	}
	defer tr.Close()

	if tr.Handle == nil {
		t.Fatal("expected open Handle in TrustResult")
	}
	if tr.Identity.IndexLow == 0 && tr.Identity.IndexHigh == 0 {
		t.Error("expected non-zero inode FileIdentity")
	}
	if tr.SignerSubject != "linux-local-elf" {
		t.Errorf("SignerSubject = %q, want linux-local-elf", tr.SignerSubject)
	}
}

func TestLinuxVerifierRejectsUntrustedCases(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()

	// 1. Disguised shell script (no .sh extension, fails ELF magic)
	script := filepath.Join(root, "resources", "bin", "language_server")
	if err := os.MkdirAll(filepath.Dir(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho pwned\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	v := &Verifier{InstallRoot: root}
	if _, err := v.Verify(script); !errors.Is(err, ErrUntrustedBinary) {
		t.Errorf("non-ELF script err = %v, want ErrUntrustedBinary", err)
	}

	// 2. Binary outside install root
	outBin := filepath.Join(outside, "language_server_linux_x64")
	writeFakeELF(t, outBin, 0o755)
	if _, err := v.Verify(outBin); !errors.Is(err, ErrOutsideInstallRoot) {
		t.Errorf("outside root err = %v, want ErrOutsideInstallRoot", err)
	}

	// 3. Symlink inside root pointing outside root (blocked by O_NOFOLLOW)
	linkBin := filepath.Join(root, "resources", "bin", "language_server_linux_arm64")
	if err := os.Symlink(outBin, linkBin); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(linkBin); !errors.Is(err, ErrUntrustedBinary) {
		t.Errorf("symlink err = %v, want ErrUntrustedBinary", err)
	}

	// 4. World-writable binary
	wwBin := filepath.Join(root, "resources", "bin", "language_server_linux_arm")
	writeFakeELF(t, wwBin, 0o777)
	if _, err := v.Verify(wwBin); !errors.Is(err, ErrUntrustedBinary) {
		t.Errorf("world-writable binary err = %v, want ErrUntrustedBinary", err)
	}

	// 5. Non-executable binary
	nxRoot := t.TempDir()
	nxBin := filepath.Join(nxRoot, "bin", "language_server")
	writeFakeELF(t, nxBin, 0o644)
	if _, err := (&Verifier{InstallRoot: nxRoot}).Verify(nxBin); !errors.Is(err, ErrUntrustedBinary) {
		t.Errorf("non-executable binary err = %v, want ErrUntrustedBinary", err)
	}

	// 6. Disallowed basename
	badName := filepath.Join(nxRoot, "bin", "antigravity")
	writeFakeELF(t, badName, 0o755)
	if _, err := (&Verifier{InstallRoot: nxRoot}).Verify(badName); !errors.Is(err, ErrUntrustedBinary) {
		t.Errorf("disallowed basename err = %v, want ErrUntrustedBinary", err)
	}

	// 7. World-writable parent directory
	wwDirRoot := t.TempDir()
	wwDir := filepath.Join(wwDirRoot, "bin")
	if err := os.MkdirAll(wwDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wwDir, 0o777); err != nil {
		t.Fatal(err)
	}
	wwDirBin := filepath.Join(wwDir, "language_server")
	writeFakeELF(t, wwDirBin, 0o755)
	if _, err := (&Verifier{InstallRoot: wwDirRoot}).Verify(wwDirBin); !errors.Is(err, ErrUntrustedBinary) {
		t.Errorf("world-writable dir err = %v, want ErrUntrustedBinary", err)
	}

	// 8. Wrong owner UID (simulated via linuxEuidFn seam)
	ownerRoot := t.TempDir()
	ownerBin := filepath.Join(ownerRoot, "bin", "language_server")
	writeFakeELF(t, ownerBin, 0o755)
	origEuid := linuxEuidFn
	linuxEuidFn = func() int { return os.Geteuid() + 12345 }
	t.Cleanup(func() { linuxEuidFn = origEuid })
	if _, err := (&Verifier{InstallRoot: ownerRoot}).Verify(ownerBin); !errors.Is(err, ErrUntrustedBinary) {
		t.Errorf("wrong owner UID err = %v, want ErrUntrustedBinary", err)
	}
}

func TestLinuxDefaultBinaryPathFindsServerInstall(t *testing.T) {
	tmpHome := t.TempDir()
	older := filepath.Join(tmpHome, ".antigravity-server", "bin", "2.37.0", "language_server")
	newer := filepath.Join(tmpHome, ".antigravity-server", "bin", "2.39.0", "language_server")
	writeFakeELF(t, older, 0o755)
	writeFakeELF(t, newer, 0o755)

	got := findLinuxBinaryInRoot(filepath.Join(tmpHome, ".antigravity-server"))
	if got != newer {
		t.Fatalf("findLinuxBinaryInRoot = %q, want %q", got, newer)
	}
}

func TestLinuxRealInstalledLanguageServerIfPresent(t *testing.T) {
	bin := DefaultBinaryPath()
	if bin == "" {
		t.Skip("no real Antigravity language_server installed on this Linux host")
	}
	v := &Verifier{}
	tr, err := v.Verify(bin)
	if err != nil {
		t.Fatalf("Verify(%q) on real installed binary failed: %v", bin, err)
	}
	defer tr.Close()

	if err := ProbeVersionGate(context.Background(), tr.Path); err != nil {
		t.Fatalf("ProbeVersionGate(%q) on real installed binary failed: %v", tr.Path, err)
	}
}
