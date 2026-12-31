//go:build darwin

package agyattach

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func writeFakeMachO(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	macho := make([]byte, 64)
	copy(macho, []byte{0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01})
	if err := os.WriteFile(path, macho, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestDarwinVerifierWithCodesignSeams(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "Contents", "Resources", "bin", "language_server_macos_arm64")
	writeFakeMachO(t, bin, 0o755)

	origVerify, origInfo := darwinCodesignVerifyFn, darwinCodesignInfoFn
	t.Cleanup(func() {
		darwinCodesignVerifyFn = origVerify
		darwinCodesignInfoFn = origInfo
	})

	darwinCodesignVerifyFn = func(string) error { return nil }
	darwinCodesignInfoFn = func(string) ([]byte, error) {
		return []byte("Authority=Developer ID Application: Google LLC (EQHXZ8M8AV)\nAuthority=Developer ID Certification Authority\nAuthority=Apple Root CA\n"), nil
	}

	v := &Verifier{InstallRoot: root}
	tr, err := v.Verify(bin)
	if err != nil {
		t.Fatalf("Verify valid macOS Mach-O failed: %v", err)
	}
	defer tr.Close()

	if tr.Handle == nil || tr.IssuerCN != "Developer ID Certification Authority" {
		t.Fatalf("unexpected TrustResult: %+v", tr)
	}

	// Revoked cert
	darwinCodesignVerifyFn = func(string) error { return ErrRevoked }
	if _, err := v.Verify(bin); !errors.Is(err, ErrRevoked) {
		t.Errorf("revoked err = %v, want ErrRevoked", err)
	}

	// Wrong signer
	darwinCodesignVerifyFn = func(string) error { return nil }
	darwinCodesignInfoFn = func(string) ([]byte, error) {
		return []byte("Authority=Developer ID Application: Evil Corp (99999)\nAuthority=Developer ID Certification Authority\n"), nil
	}
	if _, err := v.Verify(bin); !errors.Is(err, ErrWrongSigner) {
		t.Errorf("wrong signer err = %v, want ErrWrongSigner", err)
	}

	// Non-Mach-O script
	script := filepath.Join(root, "Contents", "Resources", "bin", "language_server")
	if err := os.WriteFile(script, []byte("#!/bin/zsh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(script); !errors.Is(err, ErrUntrustedBinary) {
		t.Errorf("non-Mach-O script err = %v, want ErrUntrustedBinary", err)
	}
}
