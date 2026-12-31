package install

import (
	"bytes"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestW8DTaskNameAndXMLEscapingTrickyUsersAndPaths(t *testing.T) {
	cases := []struct {
		name   string
		userID string
		dirSeg string
	}{
		{name: "apostrophe", userID: `PC\O'Connor`, dirSeg: `O'Connor`},
		{name: "german_umlauts", userID: `PC\Jörg Müller`, dirSeg: `Jörg Müller`},
		{name: "japanese_cjk", userID: `PC\田中太郎`, dirSeg: `田中太郎`},
		{name: "ampersand", userID: `PC\A&B`, dirSeg: `A&B`},
		{name: "angle_and_quote_user", userID: `PC\User<One>"Two"&'Three'`, dirSeg: `SafeDir`},
		{name: "mixed_unicode_and_symbols", userID: `DOM\Jörg O'Connor & 田中`, dirSeg: `Jörg O'Connor & 田中`},
	}

	seenTaskNames := make(map[string]string, len(cases))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			taskName, err := WatchdogTaskNameForUser(tc.userID)
			if err != nil {
				t.Fatalf("WatchdogTaskNameForUser(%q): %v", tc.userID, err)
			}
			if err := ValidateTaskName(taskName); err != nil {
				t.Fatalf("ValidateTaskName(%q): %v", taskName, err)
			}
			if prev, dup := seenTaskNames[taskName]; dup {
				t.Fatalf("task name collision %q between %q and %q", taskName, prev, tc.userID)
			}
			seenTaskNames[taskName] = tc.userID

			dir := filepath.Join(t.TempDir(), tc.dirSeg, "Programs", "a4sx", "native")
			exePath := writePrivateTestExe(t, dir, ExeName())
			spec := TaskSpec{
				ExePath: exePath,
				UserID:  tc.userID,
				Args:    `--label "O'Connor & Jörg <田中>"`,
			}

			raw, err := BuildWatchdogTaskXML(spec)
			if err != nil {
				t.Fatalf("BuildWatchdogTaskXML: %v", err)
			}
			decoded := decodeUTF16LEWithBOM(t, raw)
			xmlBody := strings.TrimPrefix(decoded, "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n")

			var parsed taskXMLDocument
			if err := xml.Unmarshal([]byte(xmlBody), &parsed); err != nil {
				t.Fatalf("xml.Unmarshal failed: %v\nxml:\n%s", err, decoded)
			}
			if parsed.Principals.Principal.RunLevel != "LeastPrivilege" {
				t.Fatalf("RunLevel = %q, want LeastPrivilege (never admin elevation)", parsed.Principals.Principal.RunLevel)
			}
			if parsed.Principals.Principal.LogonType != "InteractiveToken" {
				t.Fatalf("LogonType = %q, want InteractiveToken", parsed.Principals.Principal.LogonType)
			}
			if parsed.Principals.Principal.UserId != tc.userID {
				t.Fatalf("Principal.UserId = %q, want %q", parsed.Principals.Principal.UserId, tc.userID)
			}
			if parsed.Triggers.LogonTrigger.UserId != tc.userID {
				t.Fatalf("LogonTrigger.UserId = %q, want %q", parsed.Triggers.LogonTrigger.UserId, tc.userID)
			}
			if parsed.Actions.Exec.Command != exePath {
				t.Fatalf("Exec.Command = %q, want %q", parsed.Actions.Exec.Command, exePath)
			}
			if parsed.Actions.Exec.Arguments != spec.Args {
				t.Fatalf("Exec.Arguments = %q, want %q", parsed.Actions.Exec.Arguments, spec.Args)
			}
			if parsed.Actions.Exec.WorkingDirectory != dir {
				t.Fatalf("Exec.WorkingDirectory = %q, want %q", parsed.Actions.Exec.WorkingDirectory, dir)
			}
			if parsed.Settings.MultipleInstancesPolicy != "IgnoreNew" {
				t.Fatalf("MultipleInstancesPolicy = %q, want IgnoreNew", parsed.Settings.MultipleInstancesPolicy)
			}
			if parsed.Settings.RestartOnFailure.Count != 3 || parsed.Settings.RestartOnFailure.Interval != "PT1M" {
				t.Fatalf("RestartOnFailure = %+v, want PT1M/3", parsed.Settings.RestartOnFailure)
			}

			gotCmd, ok := ExtractTaskXMLCommand(raw)
			if !ok || gotCmd != exePath {
				t.Fatalf("ExtractTaskXMLCommand = (%q, %v), want (%q, true)", gotCmd, ok, exePath)
			}
		})
	}
}

func TestW8DQuoteTaskArg(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty", in: "", want: `""`},
		{name: "apostrophe_no_space", in: `C:\Users\O'Connor\a4sx`, want: `C:\Users\O'Connor\a4sx`},
		{name: "umlaut_with_space", in: `C:\Users\Jörg Müller\a4sx`, want: `"C:\Users\Jörg Müller\a4sx"`},
		{name: "japanese_and_amp", in: `C:\Users\田中太郎\A&B\native`, want: `C:\Users\田中太郎\A&B\native`},
		{name: "trailing_slash_with_space", in: `C:\Users\Jörg Müller\`, want: `"C:\Users\Jörg Müller\\"`},
		{name: "embedded_quote_and_slash", in: `a\"b c`, want: `"a\\\"b c"`},
		{name: "angle_brackets", in: `C:\Users\A<B>C\native`, want: `C:\Users\A<B>C\native`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := quoteTaskArg(tc.in); got != tc.want {
				t.Fatalf("quoteTaskArg(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestW8DExtractTaskXMLCommandEscapedEntities(t *testing.T) {
	cases := []struct {
		name string
		xml  string
		want string
		ok   bool
	}{
		{
			name: "utf16le_entities_and_unicode",
			xml:  `<?xml version="1.0" encoding="UTF-16"?><Task><Actions><Exec><Command>C:\Users\O&apos;Connor &amp; Jörg &lt;田中&gt; &quot;1&quot;\a4sx.exe</Command></Exec></Actions></Task>`,
			want: `C:\Users\O'Connor & Jörg <田中> "1"\a4sx.exe`,
			ok:   true,
		},
		{
			name: "bare_utf16le_bom",
			xml:  "",
			want: "",
			ok:   false,
		},
		{
			name: "malformed_xml",
			xml:  `<Task><Actions><Exec><Command>C:\unclosed`,
			want: "",
			ok:   false,
		},
		{
			name: "empty_command",
			xml:  `<Task><Actions><Exec><Command>   </Command></Exec></Actions></Task>`,
			want: "",
			ok:   false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := EncodeUTF16LE(tc.xml)
			got, ok := ExtractTaskXMLCommand(raw)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("ExtractTaskXMLCommand = (%q, %v), want (%q, %v)", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestW8DValidateManifestScopeRejectsAdminAndHKLM(t *testing.T) {
	installDir := filepath.Join(t.TempDir(), "Programs", "a4sx", "native")
	exePath := filepath.Join(installDir, ExeName())
	validReg := RegistryEntry{Hive: "HKCU", Key: RunKeyPath, Name: RunValueName, Value: `"` + exePath + `" orchestrate`}

	cases := []struct {
		name string
		mod  func(m *Manifest)
	}{
		{
			name: "hklm_hive",
			mod: func(m *Manifest) {
				m.RegistryValues = []RegistryEntry{{Hive: "HKLM", Key: RunKeyPath, Name: RunValueName, Value: "x"}}
			},
		},
		{
			name: "runonce_key",
			mod: func(m *Manifest) {
				m.RegistryValues = []RegistryEntry{{Hive: "HKCU", Key: RunKeyPath + "Once", Name: RunValueName, Value: "x"}}
			},
		},
		{
			name: "unexpected_value_name",
			mod: func(m *Manifest) {
				m.RegistryValues = []RegistryEntry{{Hive: "HKCU", Key: RunKeyPath, Name: "evil", Value: "x"}}
			},
		},
		{
			name: "program_files_install_dir",
			mod: func(m *Manifest) {
				m.InstallDir = `C:\Program Files\a4sx`
			},
		},
		{
			name: "program_files_file_entry",
			mod: func(m *Manifest) {
				m.Files = append(m.Files, `C:\Program Files\a4sx\a4sx.exe`)
			},
		},
		{
			name: "traversal_file_entry",
			mod: func(m *Manifest) {
				m.Files = append(m.Files, filepath.Join(installDir, "..", "..", "evil.exe"))
			},
		},
		{
			name: "tampered_scheduled_task",
			mod: func(m *Manifest) {
				m.ScheduledTask = `\Microsoft\Windows\SystemTask`
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := &Manifest{
				V:              ManifestVersion,
				InstallDir:     installDir,
				ExePath:        exePath,
				Files:          []string{exePath},
				RegistryValues: []RegistryEntry{validReg},
			}
			tc.mod(m)
			if err := ValidateManifestScope(m, ManifestScope{InstallDir: installDir}); !errors.Is(err, ErrManifestInvalid) {
				t.Fatalf("expected ErrManifestInvalid, got %v", err)
			}
		})
	}
}

func TestW8DMissingOrCorruptManifestRecoveryNeverPanicsOrWipes(t *testing.T) {
	cases := []struct {
		name    string
		setup   func(t *testing.T, p string) []byte
		wantErr error
	}{
		{
			name:    "missing",
			setup:   func(_ *testing.T, _ string) []byte { return nil },
			wantErr: ErrManifestMissing,
		},
		{
			name: "truncated_json",
			setup: func(t *testing.T, p string) []byte {
				b := []byte(`{"v":1,"install_dir":"C:\\tmp`)
				if err := os.WriteFile(p, b, 0o600); err != nil {
					t.Fatal(err)
				}
				return b
			},
			wantErr: ErrManifestInvalid,
		},
		{
			name: "empty_file",
			setup: func(t *testing.T, p string) []byte {
				b := []byte{}
				if err := os.WriteFile(p, b, 0o600); err != nil {
					t.Fatal(err)
				}
				return b
			},
			wantErr: ErrManifestInvalid,
		},
		{
			name: "wrong_version",
			setup: func(t *testing.T, p string) []byte {
				b := []byte(`{"v":99,"install_dir":"x","exe_path":"y"}`)
				if err := os.WriteFile(p, b, 0o600); err != nil {
					t.Fatal(err)
				}
				return b
			},
			wantErr: ErrManifestInvalid,
		},
		{
			name: "unknown_field",
			setup: func(t *testing.T, p string) []byte {
				b := []byte(`{"v":1,"install_dir":"x","exe_path":"y","extra":true}`)
				if err := os.WriteFile(p, b, 0o600); err != nil {
					t.Fatal(err)
				}
				return b
			},
			wantErr: ErrManifestInvalid,
		},
		{
			name: "trailing_garbage",
			setup: func(t *testing.T, p string) []byte {
				b := []byte(`{"v":1,"install_dir":"x","exe_path":"y"}{"junk":1}`)
				if err := os.WriteFile(p, b, 0o600); err != nil {
					t.Fatal(err)
				}
				return b
			},
			wantErr: ErrManifestInvalid,
		},
		{
			name: "oversized",
			setup: func(t *testing.T, p string) []byte {
				b := bytes.Repeat([]byte(" "), maxManifestBytes+1)
				if err := os.WriteFile(p, b, 0o600); err != nil {
					t.Fatal(err)
				}
				return b
			},
			wantErr: ErrManifestInvalid,
		},
		{
			name: "directory_instead_of_file",
			setup: func(t *testing.T, p string) []byte {
				if err := os.Mkdir(p, 0o700); err != nil {
					t.Fatal(err)
				}
				return nil
			},
			wantErr: ErrUnsafePath,
		},
	}

	for _, tc := range cases {
		t.Run("manifest_"+tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, ManifestFileName)
			orig := tc.setup(t, p)

			if _, err := ReadManifest(p); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ReadManifest: got %v, want %v", err, tc.wantErr)
			}
			// Uninstall must refuse honestly and leave corrupt/missing state untouched.
			if _, err := Uninstall(UninstallOptions{
				InstallDir:      dir,
				SkipStopProxies: true,
				Reg:             newMemReg(),
				TaskRunner:      newMemTaskRunner(),
			}); !errors.Is(err, tc.wantErr) {
				t.Fatalf("Uninstall: got %v, want %v", err, tc.wantErr)
			}
			if orig != nil {
				after, err := os.ReadFile(p)
				if err != nil {
					t.Fatalf("corrupt manifest vanished after ReadManifest/Uninstall: %v", err)
				}
				if !bytes.Equal(after, orig) {
					t.Fatalf("corrupt manifest was silently modified")
				}
			}
		})
	}

	// Desktop companion manifest: missing / corrupt / wrong version / trailing garbage.
	t.Run("desktop_manifest_corrupt_preserved", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, DesktopInstallFileName)
		if _, err := ReadDesktopInstall(p); !errors.Is(err, ErrManifestMissing) {
			t.Fatalf("missing ReadDesktopInstall: got %v, want ErrManifestMissing", err)
		}
		for _, bad := range []string{
			"",
			"{bad",
			`{"v":2}`,
			`{"v":1}{}`,
		} {
			if err := os.WriteFile(p, []byte(bad), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := ReadDesktopInstall(p); !errors.Is(err, ErrManifestInvalid) {
				t.Fatalf("ReadDesktopInstall(%q): got %v, want ErrManifestInvalid", bad, err)
			}
			after, err := os.ReadFile(p)
			if err != nil || string(after) != bad {
				t.Fatalf("ReadDesktopInstall modified or wiped %q (err=%v)", bad, err)
			}
		}
	})

	// Strict desktop Install must refuse to overwrite an unreadable existing manifest.
	t.Run("strict_install_refuses_corrupt_manifest", func(t *testing.T) {
		tmp := t.TempDir()
		srcExe, hashes := writeFourBinaryBundle(t, filepath.Join(tmp, "bundle"), "v1")
		defer SetExpectedWatchdogSHA256ForTest(hashes[WatchdogExeName()])()

		installDir := filepath.Join(tmp, "Programs", "a4sx", "native")
		if err := ensurePrivateDir(installDir); err != nil {
			t.Fatal(err)
		}
		corrupt := []byte(`{"v":1,corrupt`)
		manifestPath := filepath.Join(installDir, ManifestFileName)
		if err := os.WriteFile(manifestPath, corrupt, 0o600); err != nil {
			t.Fatal(err)
		}

		_, err := Install(InstallOptions{
			InstallDir:                installDir,
			SourceExe:                 srcExe,
			SkipStartMenu:             true,
			RequireAllDesktopBinaries: true,
			ExpectedHashes:            hashes,
			SourceCLIVersion:          "1.0.4",
			SourceAppVersion:          "0.1.6-beta",
			Reg:                       newMemReg(),
			TaskRunner:                newMemTaskRunner(),
		})
		if !errors.Is(err, ErrManifestInvalid) {
			t.Fatalf("Install over corrupt manifest: got %v, want ErrManifestInvalid", err)
		}
		after, rerr := os.ReadFile(manifestPath)
		if rerr != nil || !bytes.Equal(after, corrupt) {
			t.Fatalf("Install silently wiped or modified corrupt manifest: err=%v after=%q", rerr, after)
		}
	})

	// Verify RunKeyPath constant itself is never HKLM or Program Files.
	if runtime.GOOS == "windows" {
		if strings.Contains(strings.ToUpper(RunKeyPath), "HKLM") || strings.Contains(strings.ToUpper(RunKeyPath), "LOCAL_MACHINE") {
			t.Fatalf("RunKeyPath must be per-user HKCU subkey, got %q", RunKeyPath)
		}
	}
}
