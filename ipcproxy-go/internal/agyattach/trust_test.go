package agyattach

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifierRejectsBatchWrappersEverywhere(t *testing.T) {
	v := &Verifier{}
	for _, p := range []string{
		`C:\Users\u\language_server.bat`, `C:\Users\u\language_server.CMD`,
		"/tmp/agy.bat", "/tmp/agy.cmd",
		"/tmp/language_server.sh", "/tmp/language_server.BASH",
		"/Users/u/language_server.zsh", "/Applications/Antigravity.app/language_server.command",
	} {
		if _, err := v.Verify(p); !errors.Is(err, ErrWrapperForbidden) {
			t.Errorf("Verify(%q) err = %v, want ErrWrapperForbidden", p, err)
		}
		if err := ProbeVersionGateWithRunner(context.Background(), nil, p); !errors.Is(err, ErrVersionGateFailed) {
			t.Errorf("ProbeVersionGateWithRunner(%q) err = %v, want ErrVersionGateFailed", p, err)
		}
		if started, err := DeliverPointer(context.Background(), nil, p, "conv_123", ShortRef("m1")); started || !errors.Is(err, ErrWrapperForbidden) {
			t.Errorf("DeliverPointer(%q) = (%v, %v), want (false, ErrWrapperForbidden)", p, started, err)
		}
	}
}

func TestIsLanguageServerBasenameForOS(t *testing.T) {
	cases := []struct {
		goos, path string
		want       bool
	}{
		{"windows", `C:\Users\u\AppData\Local\Programs\Antigravity\resources\bin\language_server_windows_x64.exe`, true},
		{"windows", `C:\Program Files\Antigravity\Antigravity.exe`, false},
		{"darwin", "/Applications/Antigravity.app/Contents/Resources/bin/language_server_macos_arm64", true},
		{"darwin", "/Applications/Antigravity.app/Contents/Resources/bin/Language_Server_MacOS_X64", true},
		{"darwin", "/Applications/Antigravity.app/Contents/MacOS/Antigravity", false},
		{"linux", "/usr/share/antigravity/resources/bin/language_server_linux_x64", true},
		{"linux", "/home/u/.antigravity-server/bin/2.38.0/language_server", true},
		{"linux", "/usr/share/antigravity/resources/bin/Language_Server", false}, // case-sensitive on Linux
		{"linux", "/usr/share/antigravity/antigravity", false},
		{"freebsd", "/usr/local/bin/language_server", false},
	}
	for _, tc := range cases {
		if got := IsLanguageServerBasenameForOS(tc.goos, tc.path); got != tc.want {
			t.Errorf("IsLanguageServerBasenameForOS(%q, %q) = %v, want %v", tc.goos, tc.path, got, tc.want)
		}
	}
}

func TestBinaryMagicHelpers(t *testing.T) {
	if !isELFMagic([]byte{0x7f, 'E', 'L', 'F', 2, 1}) {
		t.Error("expected ELF magic to pass")
	}
	if isELFMagic([]byte("#!/bin/sh\n")) {
		t.Error("expected shell shebang to fail ELF magic")
	}
	for _, hdr := range [][]byte{
		{0xfe, 0xed, 0xfa, 0xce},
		{0xce, 0xfa, 0xed, 0xfe},
		{0xfe, 0xed, 0xfa, 0xcf},
		{0xcf, 0xfa, 0xed, 0xfe},
		{0xca, 0xfe, 0xba, 0xbe},
		{0xbe, 0xba, 0xfe, 0xca},
	} {
		if !isMachOMagic(hdr) {
			t.Errorf("expected Mach-O header %x to pass", hdr)
		}
	}
	if isMachOMagic([]byte("#!/bin/zsh\n")) || isMachOMagic([]byte{0x7f, 'E', 'L', 'F'}) {
		t.Error("expected non-Mach-O headers to fail")
	}
}

func TestDarwinCodesignAuthorityParsingAndVerification(t *testing.T) {
	sample := []byte(`Executable=/Applications/Antigravity.app/Contents/Resources/bin/language_server_macos_arm64
Identifier=com.google.antigravity.language-server
Format=Mach-O thin (arm64)
Authority=Developer ID Application: Google LLC (EQHXZ8M8AV)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
Timestamp=Dec 5, 2026 at 10:00:00 AM
`)
	auths := parseDarwinCodesignAuthorities(sample)
	if len(auths) != 3 {
		t.Fatalf("got %d authorities (%v), want 3", len(auths), auths)
	}
	subj, ca, err := verifyDarwinAuthorities(auths, DarwinAllowedIssuingCAs)
	if err != nil {
		t.Fatalf("verifyDarwinAuthorities valid Google chain err = %v", err)
	}
	if subj != "Developer ID Application: Google LLC (EQHXZ8M8AV)" || ca != "Developer ID Certification Authority" {
		t.Fatalf("unexpected signer/ca: %q / %q", subj, ca)
	}

	// Wrong signer (including spoofing prefix/suffix)
	for _, badLeaf := range []string{
		"Developer ID Application: Evil Corp (12345)",
		"Developer ID Application: Evil Google LLC (12345)",
		"Developer ID Application: Google LLC Spoof (12345)",
	} {
		_, _, err := verifyDarwinAuthorities([]string{badLeaf, "Developer ID Certification Authority"}, DarwinAllowedIssuingCAs)
		if !errors.Is(err, ErrWrongSigner) {
			t.Errorf("badLeaf %q err = %v, want ErrWrongSigner", badLeaf, err)
		}
	}

	// Wrong issuing CA
	_, _, err = verifyDarwinAuthorities([]string{
		"Developer ID Application: Google LLC (EQHXZ8M8AV)",
		"Untrusted Self-Signed CA",
	}, DarwinAllowedIssuingCAs)
	if !errors.Is(err, ErrWrongIssuerCA) {
		t.Errorf("wrong CA err = %v, want ErrWrongIssuerCA", err)
	}

	// Empty authorities
	if _, _, err := verifyDarwinAuthorities(nil, DarwinAllowedIssuingCAs); !errors.Is(err, ErrUntrustedBinary) {
		t.Errorf("empty authorities err = %v, want ErrUntrustedBinary", err)
	}
}

func TestPickLatestVersionDir(t *testing.T) {
	binDir := t.TempDir()
	for _, ver := range []string{"2.37.1", "2.39.0", "2.38.5", "not-a-version"} {
		dir := filepath.Join(binDir, ver)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "language_server"), []byte("x"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	got := pickLatestVersionDir(binDir, linuxLanguageServerCandidates)
	want := filepath.Join(binDir, "2.39.0", "language_server")
	if got != want {
		t.Fatalf("pickLatestVersionDir = %q, want %q", got, want)
	}
}

func TestTrustResultCloseNilSafe(t *testing.T) {
	var tr *TrustResult
	if err := tr.Close(); err != nil {
		t.Fatalf("nil Close err = %v", err)
	}
	tr2 := &TrustResult{}
	if err := tr2.Close(); err != nil {
		t.Fatalf("empty Close err = %v", err)
	}
}
