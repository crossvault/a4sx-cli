//go:build windows

package install

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestW8DWindowsDefaultPerUserPathsNeverUseProgramFiles(t *testing.T) {
	cases := []struct {
		name string
		user string
	}{
		{name: "apostrophe", user: `O'Connor`},
		{name: "german_umlauts", user: `Jörg Müller`},
		{name: "japanese_cjk", user: `田中太郎`},
		{name: "ampersand", user: `A&B`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := filepath.Join(t.TempDir(), tc.user)
			local := filepath.Join(base, "AppData", "Local")
			roaming := filepath.Join(base, "AppData", "Roaming")
			t.Setenv("LOCALAPPDATA", local)
			t.Setenv("APPDATA", roaming)

			installDir, err := DefaultInstallDir()
			if err != nil {
				t.Fatalf("DefaultInstallDir: %v", err)
			}
			wantInstall := filepath.Join(local, "Programs", "a4sx", "native")
			if !sameCleanPath(installDir, wantInstall) {
				t.Fatalf("DefaultInstallDir = %q, want %q", installDir, wantInstall)
			}
			if strings.Contains(strings.ToLower(installDir), "program files") {
				t.Fatalf("DefaultInstallDir must never use Program Files: %q", installDir)
			}

			smDir, err := DefaultStartMenuDir()
			if err != nil {
				t.Fatalf("DefaultStartMenuDir: %v", err)
			}
			wantSM := filepath.Join(roaming, "Microsoft", "Windows", "Start Menu", "Programs")
			if !sameCleanPath(smDir, wantSM) {
				t.Fatalf("DefaultStartMenuDir = %q, want %q", smDir, wantSM)
			}
			if strings.Contains(strings.ToLower(smDir), "program files") {
				t.Fatalf("DefaultStartMenuDir must never use Program Files: %q", smDir)
			}
		})
	}

	t.Run("fallback_when_appdata_env_empty", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "Jörg O'Connor")
		t.Setenv("LOCALAPPDATA", "")
		t.Setenv("APPDATA", "")
		t.Setenv("USERPROFILE", home)

		installDir, err := DefaultInstallDir()
		if err != nil {
			t.Fatalf("DefaultInstallDir fallback: %v", err)
		}
		if !sameCleanPath(installDir, filepath.Join(home, "AppData", "Local", "Programs", "a4sx", "native")) {
			t.Fatalf("DefaultInstallDir fallback = %q", installDir)
		}
		if strings.Contains(strings.ToLower(installDir), "program files") {
			t.Fatalf("fallback installDir must never use Program Files: %q", installDir)
		}

		smDir, err := DefaultStartMenuDir()
		if err != nil {
			t.Fatalf("DefaultStartMenuDir fallback: %v", err)
		}
		if !sameCleanPath(smDir, filepath.Join(home, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs")) {
			t.Fatalf("DefaultStartMenuDir fallback = %q", smDir)
		}
	})
}

func TestW8DNormalizeTaskXMLUTF16LERejectsBareOrOddBOM(t *testing.T) {
	cases := []struct {
		name    string
		raw     []byte
		wantNil bool
	}{
		{name: "empty", raw: nil, wantNil: true},
		{name: "bare_utf16le_bom", raw: []byte{0xFF, 0xFE}, wantNil: true},
		{name: "odd_length_utf16le", raw: []byte{0xFF, 0xFE, '<'}, wantNil: true},
		{name: "whitespace_only_utf16le", raw: EncodeUTF16LE("   \r\n\t "), wantNil: true},
		{name: "valid_utf16le", raw: EncodeUTF16LE(`<?xml version="1.0" encoding="UTF-16"?><Task/>`), wantNil: false},
	}

	taskName, err := WatchdogTaskNameForUser("S-1-5-21-1-2-3-1001")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeTaskXMLUTF16LE(tc.raw)
			if (len(got) == 0) != tc.wantNil {
				t.Fatalf("normalizeTaskXMLUTF16LE len=%d, wantNil=%v", len(got), tc.wantNil)
			}

			runner := &winTaskRunner{
				tempDir: filepath.Join(t.TempDir(), "xml"),
				execFn: func(string, ...string) ([]byte, error) {
					return tc.raw, nil
				},
			}
			_, exists, qerr := runner.QueryXML(taskName)
			if tc.wantNil {
				if !errors.Is(qerr, ErrUnsafeTask) || exists {
					t.Fatalf("QueryXML expected (exists=false, ErrUnsafeTask), got (exists=%v, err=%v)", exists, qerr)
				}
			} else if qerr != nil || !exists {
				t.Fatalf("QueryXML expected (exists=true, nil), got (exists=%v, err=%v)", exists, qerr)
			}
		})
	}
}
