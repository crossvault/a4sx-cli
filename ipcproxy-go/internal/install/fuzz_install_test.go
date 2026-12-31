package install

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

func FuzzManifestParseAndScope(f *testing.F) {
	f.Add([]byte(`{"v":1,"installed_at":"2026-12-25T00:00:00Z","install_dir":"C:\\Users\\a\\AppData\\Local\\Programs\\a4sx","exe_path":"C:\\Users\\a\\AppData\\Local\\Programs\\a4sx\\a4sx.exe","files":["C:\\Users\\a\\AppData\\Local\\Programs\\a4sx\\a4sx.exe"]}`), "", "", "", "", "", "")
	f.Add([]byte(`{"v":1,"install_dir":"x","exe_path":"y","unknown_field":true}`), `..\evil`, "HKLM", RunKeyPath, RunValueName, `\a4sx\host-watchdog-0123456789ab`, "a4sx.lnk")
	f.Add([]byte(`{"v":1,"install_dir":"x","exe_path":"y"}{"trailing":1}`), "", "HKCU", `Software\Evil`, RunValueName, `\Microsoft\Windows\Evil`, "")
	f.Add([]byte(`{"v":2,"install_dir":"x","exe_path":"y"}`), "a4sx-ipc-proxy.exe", "HKCU", RunKeyPath, "evil", `\a4sx\host-watchdog-0123456789AB`, "")
	f.Add([]byte(`{"v":1,"install_dir":"x","exe_path":"y","files":["a","b","c"]}`), "a4sx-recover.exe", "hkcu", RunKeyPath, "a4sx", `\a4sx\host-watchdog-0123456789ab\..\x`, "other.lnk")
	f.Add([]byte{}, "a4sx.exe\x00", "HKCU", RunKeyPath, "a4sx\r\n", `\a4sx\host-watchdog-0123456789ab `, "")
	f.Add([]byte{0xff, 0xfe, '{', 0, '}', 0}, "", "", "", "", "", "")

	dir := f.TempDir()
	installDir := filepath.Join(dir, "prog")
	smDir := filepath.Join(dir, "sm")
	stateDir := filepath.Join(dir, "state")
	scope := ManifestScope{
		InstallDir:   installDir,
		StartMenuDir: smDir,
		StateDir:     stateDir,
	}
	absInstall, err := filepath.Abs(installDir)
	if err != nil {
		f.Fatalf("abs installDir: %v", err)
	}
	absSM, err := filepath.Abs(smDir)
	if err != nil {
		f.Fatalf("abs smDir: %v", err)
	}
	absState, err := filepath.Abs(stateDir)
	if err != nil {
		f.Fatalf("abs stateDir: %v", err)
	}
	wantExe := filepath.Join(absInstall, ExeName())
	wantTray := filepath.Join(absInstall, TrayExeName())
	wantWD := filepath.Join(absInstall, WatchdogExeName())
	wantLnk := filepath.Join(absSM, "a4sx.lnk")
	wantMkt := filepath.Join(absState, "a4sx", "claude-code-plugin")
	wantPlugin := filepath.Join(wantMkt, "a4sx-mesh")

	checkManifestScopeInvariants := func(t *testing.T, m *Manifest) {
		t.Helper()
		if !sameCleanPath(m.InstallDir, absInstall) {
			t.Fatalf("ValidateManifestScope accepted install_dir %q (want %q)", m.InstallDir, absInstall)
		}
		if !sameCleanPath(m.ExePath, wantExe) {
			t.Fatalf("ValidateManifestScope accepted exe_path %q (want %q)", m.ExePath, wantExe)
		}
		for _, file := range m.Files {
			if !sameCleanPath(file, wantExe) && !sameCleanPath(file, wantTray) && !sameCleanPath(file, wantWD) {
				t.Fatalf("ValidateManifestScope accepted out-of-scope file %q", file)
			}
		}
		if m.ShortcutPath != "" && !sameCleanPath(m.ShortcutPath, wantLnk) {
			t.Fatalf("ValidateManifestScope accepted out-of-scope shortcut %q", m.ShortcutPath)
		}
		if m.MarketplaceDir != "" && !sameCleanPath(m.MarketplaceDir, wantMkt) {
			t.Fatalf("ValidateManifestScope accepted out-of-scope marketplace_dir %q", m.MarketplaceDir)
		}
		if m.PluginDir != "" && !sameCleanPath(m.PluginDir, wantPlugin) {
			t.Fatalf("ValidateManifestScope accepted out-of-scope plugin_dir %q", m.PluginDir)
		}
		for _, e := range m.RegistryValues {
			if !strings.EqualFold(e.Hive, "HKCU") || !strings.EqualFold(e.Key, RunKeyPath) || !strings.EqualFold(e.Name, RunValueName) {
				t.Fatalf("ValidateManifestScope accepted forbidden registry entry %+v", e)
			}
		}
		if m.ScheduledTask != "" {
			if err := ValidateTaskName(m.ScheduledTask); err != nil {
				t.Fatalf("ValidateManifestScope accepted invalid task %q: %v", m.ScheduledTask, err)
			}
		}
	}

	decodeStrictManifest := func(raw []byte) (*Manifest, error) {
		var m Manifest
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&m); err != nil {
			return nil, err
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return nil, ErrManifestInvalid
		}
		if m.V != ManifestVersion || m.InstallDir == "" || m.ExePath == "" {
			return nil, ErrManifestInvalid
		}
		return &m, nil
	}

	f.Fuzz(func(t *testing.T, raw []byte, extraFile, hive, key, name, taskName, shortcut string) {
		if len(raw) > 64*1024 {
			raw = raw[:64*1024]
		}
		m, err := decodeStrictManifest(raw)
		if err == nil {
			if m == nil || m.V != ManifestVersion || m.InstallDir == "" || m.ExePath == "" {
				t.Fatalf("decodeStrictManifest returned invalid manifest: %+v", m)
			}
			if verr := ValidateManifestScope(m, scope); verr == nil {
				checkManifestScopeInvariants(t, m)
			}
		}

		// Direct scope validator fuzzing bypassing JSON encoding overhead.
		synth := &Manifest{
			V:            ManifestVersion,
			InstallDir:   absInstall,
			ExePath:      wantExe,
			Files:        []string{extraFile},
			ShortcutPath: shortcut,
			RegistryValues: []RegistryEntry{
				{Hive: hive, Key: key, Name: name, Value: wantExe},
			},
			ScheduledTask: taskName,
		}
		if verr := ValidateManifestScope(synth, scope); verr == nil {
			checkManifestScopeInvariants(t, synth)
		}

		// Verify strict rejection of unknown fields.
		if err == nil {
			var probe map[string]any
			if jerr := json.Unmarshal(raw, &probe); jerr == nil && probe != nil {
				probe["__a8e_unknown_field__"] = 1
				if mod, merr := json.Marshal(probe); merr == nil {
					if _, rerr := decodeStrictManifest(mod); rerr == nil {
						t.Fatalf("strict manifest decoder accepted unknown field")
					}
				}
			}
		}
	})
}

func FuzzDesktopInstallParseAndScope(f *testing.F) {
	validHash := strings.Repeat("a", 64)
	f.Add([]byte(`{"v":1,"cli_version":"1.2.3","app_version":"0.1.5","file_hashes":{"a4sx.exe":"`+validHash+`"}}`), "a4sx.exe", validHash, "", "", "")
	f.Add([]byte(`{"v":1,"future_field":{"nested":true}}`), "a4sx-recover.exe", validHash, "a4sx-recover.exe", "a4sx-recover.exe", strings.ToUpper(validHash))
	f.Add([]byte(`{"v":1,"extra_files":["C:\\evil\\cmd.exe"]}`), "../a4sx.exe", strings.Repeat("0", 63), "", "", validHash+"0")
	f.Add([]byte(`{"v":1}{"extra":1}`), `a4sx\..\a4sx.exe`, strings.Repeat("g", 64), "", "", validHash[:63]+"G")
	f.Add([]byte(`{"v":0}`), "", "", "", "", "")
	f.Add([]byte{}, "a4sx-ipc-proxy.exe", " "+validHash, "", "", "\x00"+validHash)

	dir := f.TempDir()
	installDir := filepath.Join(dir, "prog")
	absInstall, err := filepath.Abs(installDir)
	if err != nil {
		f.Fatalf("abs installDir: %v", err)
	}
	wantProxy := filepath.Join(absInstall, ProxyExeName())
	wantRecover := filepath.Join(absInstall, RecoverExeName())

	decodeDesktopInstall := func(raw []byte) (*DesktopInstall, error) {
		var d DesktopInstall
		dec := json.NewDecoder(bytes.NewReader(raw))
		if err := dec.Decode(&d); err != nil {
			return nil, err
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return nil, ErrManifestInvalid
		}
		if d.V != DesktopInstallVersion {
			return nil, ErrManifestInvalid
		}
		return &d, nil
	}

	isStrictLowerHex64 := func(s string) bool {
		if len(s) != 64 {
			return false
		}
		for i := 0; i < len(s); i++ {
			c := s[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
		return true
	}

	checkDesktopInvariants := func(t *testing.T, d *DesktopInstall) {
		t.Helper()
		for _, ef := range d.ExtraFiles {
			if !sameCleanPath(ef, wantProxy) {
				t.Fatalf("ValidateDesktopInstallScope accepted out-of-scope extra_file %q", ef)
			}
		}
		for name, digest := range d.FileHashes {
			if isRecoverExeName(name) || strings.ContainsAny(name, `/\`) {
				t.Fatalf("ValidateDesktopInstallScope accepted forbidden file_hash key %q", name)
			}
			if !isAllowedBinaryBaseName(name) {
				t.Fatalf("ValidateDesktopInstallScope accepted non-allowlisted file_hash key %q", name)
			}
			if !isStrictLowerHex64(digest) {
				t.Fatalf("ValidateDesktopInstallScope accepted non-lower-hex64 digest %q for %q", digest, name)
			}
		}
		if d.RecoverFile != "" && !sameCleanPath(d.RecoverFile, wantRecover) {
			t.Fatalf("ValidateDesktopInstallScope accepted out-of-scope recover_file %q", d.RecoverFile)
		}
		if d.RecoverSHA256 != "" && !isStrictLowerHex64(d.RecoverSHA256) {
			t.Fatalf("ValidateDesktopInstallScope accepted invalid recover_sha256 %q", d.RecoverSHA256)
		}
	}

	f.Fuzz(func(t *testing.T, raw []byte, hashName, hashVal, extraFile, recoverFile, recoverSHA string) {
		if len(raw) > 64*1024 {
			raw = raw[:64*1024]
		}
		d, err := decodeDesktopInstall(raw)
		if err == nil {
			if d == nil || d.V != DesktopInstallVersion {
				t.Fatalf("decodeDesktopInstall returned invalid struct: %+v", d)
			}
			if verr := ValidateDesktopInstallScope(d, absInstall); verr == nil {
				checkDesktopInvariants(t, d)
			}
		}

		// Direct helper & scope validation invariants.
		if isValidLowerHexSHA256(hashVal) != isStrictLowerHex64(hashVal) {
			t.Fatalf("isValidLowerHexSHA256 mismatch on %q", hashVal)
		}
		if isAllowedBinaryBaseName(hashName) {
			if isRecoverExeName(hashName) || strings.ContainsAny(hashName, `/\`) {
				t.Fatalf("isAllowedBinaryBaseName accepted forbidden name %q", hashName)
			}
		}

		synth := &DesktopInstall{
			V:             DesktopInstallVersion,
			FileHashes:    map[string]string{hashName: hashVal},
			ExtraFiles:    []string{extraFile},
			RecoverFile:   recoverFile,
			RecoverSHA256: recoverSHA,
		}
		if verr := ValidateDesktopInstallScope(synth, absInstall); verr == nil {
			checkDesktopInvariants(t, synth)
		}
	})
}

func FuzzTaskXMLAndValidators(f *testing.F) {
	validUTF8XML := `<?xml version="1.0" encoding="UTF-8"?><Task><Actions><Exec><Command>"C:\Program Files\a4sx\a4sx.exe"</Command></Exec></Actions></Task>`
	f.Add([]byte(validUTF8XML), `\a4sx\host-watchdog-0123456789ab`, `S-1-5-21-1000-1001-1002-1003`, `orchestrate --no-tray`, `hello <world> & "quotes"`)
	f.Add(EncodeUTF16LE(validUTF8XML), `\a4sx\host-watchdog-0123456789AB`, `SYSTEM`, `a "b" c\`, "line1\nline2\t\r")
	f.Add([]byte{0xFF, 0xFE}, `\a4sx\host-watchdog-0123456789ab\evil`, `NT AUTHORITY\SYSTEM`, ``, "\x00\x01\x07\x0b\x0c\x1f\x7f")
	f.Add([]byte{0xFF, 0xFE, 0x41}, `/a4sx/host-watchdog-0123456789ab`, `S-1-5-18`, `\\`, "]]>")
	f.Add([]byte("\xef\xbb\xbf   <Task><Actions><Exec><Command></Command></Exec></Actions></Task>"), `\a4sx\host-watchdog-0123456789ab`+"\n", `S-1-5-19`, `"trailing\\"`, "</v><evil/>")
	f.Add([]byte("<Task><Actions><Exec><Command>a4sx.exe</Command>"), "", `DOMAIN\SYSTEM`, `x"y`, string([]byte{0xff, 0xfe, 0x00}))
	f.Add([]byte{}, "", "S-1-5-20\x00", " \t ", "")

	isForbiddenPrincipal := func(u string) bool {
		norm := strings.ToUpper(strings.TrimSpace(u))
		switch norm {
		case "SYSTEM", "LOCALSYSTEM", "LOCAL SYSTEM", `NT AUTHORITY\SYSTEM`, "S-1-5-18",
			"LOCALSERVICE", "LOCAL SERVICE", `NT AUTHORITY\LOCAL SERVICE`, "S-1-5-19",
			"NETWORKSERVICE", "NETWORK SERVICE", `NT AUTHORITY\NETWORK SERVICE`, "S-1-5-20":
			return true
		}
		return strings.HasSuffix(norm, `\SYSTEM`)
	}

	f.Fuzz(func(t *testing.T, raw []byte, taskName, principal, arg, text string) {
		decoded := decodeTaskXMLToUTF8(raw)
		if len(decoded) > len(raw)*4+16 {
			t.Fatalf("decodeTaskXMLToUTF8 expanded input unexpectedly: %d -> %d", len(raw), len(decoded))
		}

		if cmd, ok := ExtractTaskXMLCommand(raw); ok {
			if cmd == "" {
				t.Fatalf("ExtractTaskXMLCommand returned ok=true with empty command")
			}
			if cmd != strings.TrimSpace(cmd) {
				t.Fatalf("ExtractTaskXMLCommand returned untrimmed command %q", cmd)
			}
			if strings.HasPrefix(cmd, `"`) || strings.HasSuffix(cmd, `"`) {
				t.Fatalf("ExtractTaskXMLCommand left surrounding quote in %q", cmd)
			}
		}

		if err := ValidateTaskName(taskName); err == nil {
			if hasControlChars(taskName) || strings.Contains(taskName, "/") || strings.Contains(taskName, "..") {
				t.Fatalf("ValidateTaskName accepted unsafe name %q", taskName)
			}
			if !watchdogTaskNameRE.MatchString(taskName) {
				t.Fatalf("ValidateTaskName accepted non-matching name %q", taskName)
			}
		}

		if err := ValidateTaskPrincipal(principal); err == nil {
			if hasControlChars(principal) || isForbiddenPrincipal(principal) {
				t.Fatalf("ValidateTaskPrincipal accepted forbidden principal %q", principal)
			}
		}

		if strings.TrimSpace(principal) != "" {
			if tn1, err := WatchdogTaskNameForUser(principal); err == nil {
				if err := ValidateTaskName(tn1); err != nil {
					t.Fatalf("WatchdogTaskNameForUser returned invalid name %q: %v", tn1, err)
				}
				tn2, err2 := WatchdogTaskNameForUser(principal)
				if err2 != nil || tn1 != tn2 {
					t.Fatalf("WatchdogTaskNameForUser non-deterministic: %q/%v vs %q/%v", tn1, err, tn2, err2)
				}
			}
		}

		q := quoteTaskArg(arg)
		if len(q) > len(arg)*4+4 {
			t.Fatalf("quoteTaskArg expanded input unexpectedly: %d -> %d", len(arg), len(q))
		}
		if arg == "" || strings.ContainsAny(arg, " \t\"") {
			if len(q) < 2 || q[0] != '"' || q[len(q)-1] != '"' {
				t.Fatalf("quoteTaskArg did not quote %q -> %q", arg, q)
			}
		}

		esc, err := xmlEscapeString(text)
		if err == nil {
			var doc struct {
				V string `xml:"v"`
			}
			wrapped := "<r><v>" + esc + "</v></r>"
			if uerr := xml.Unmarshal([]byte(wrapped), &doc); uerr != nil {
				t.Fatalf("xmlEscapeString produced unparseable XML for %q: %v", text, uerr)
			}
		}
	})
}

func FuzzVersionAndPathParsers(f *testing.F) {
	f.Add("a4sx 1.2.3\n", `{"cli":"1.2.3"}`, `"C:\Program Files\a4sx\a4sx-mesh.exe" --hidden`, `/usr/bin/a4sx-mesh --cell "c1"`)
	f.Add("\x1b[32mv0.59.158-beta.1+build.4\x1b[0m\r\n", `{"cli":"1.2.3","extra":1}`, `C:\a4sx\a4sx.exe --flag`, `'/opt/a 4/a4sx' 'arg\'' '$$' '%%'`)
	f.Add("0.0.0-dev", `{"cli":"1.2.3"} {}`, `""`, `unterminated "quote`)
	f.Add("dev", `{"cli":"not-a-semver"}`, `"unterminated`, `trailing\`)
	f.Add("v1.2.3.4", `{}`, `  a4sx-mesh.exe  `, ``)
	f.Add("\n\n  \x1b[1;31merror\x1b[0m\n1.2.3", ``, `"C:\a\"b\c.exe" x`, `a	b	c`)

	f.Fuzz(func(t *testing.T, verRaw string, jsonRaw string, runCmd string, execStart string) {
		if v := ExtractVersionString(verRaw); v != "" {
			if _, err := release.ParseAppVersion(v); err != nil {
				t.Fatalf("ExtractVersionString returned invalid app version %q: %v", v, err)
			}
			if strings.HasPrefix(v, "v") || strings.ContainsAny(v, "\x1b \t\r\n\x00") {
				t.Fatalf("ExtractVersionString returned dirty version %q", v)
			}
			if again := ExtractVersionString(v); again != v {
				t.Fatalf("ExtractVersionString not idempotent: %q -> %q", v, again)
			}
		}

		if v := normalizeInstallVersion(verRaw); v != "" {
			if _, err := release.ParseAppVersion(v); err != nil {
				t.Fatalf("normalizeInstallVersion returned invalid app version %q: %v", v, err)
			}
			switch v {
			case "dev", "0.0.0", "0.0.0-go", "0.0.0-dev":
				t.Fatalf("normalizeInstallVersion failed to reject sentinel %q", v)
			}
			if strings.HasPrefix(v, "v") {
				t.Fatalf("normalizeInstallVersion left leading v in %q", v)
			}
		}

		if v := normalizeJournalVersion(verRaw); v != "" {
			if strings.ContainsRune(v, 0) || strings.ContainsAny(v, " \t\r\n") {
				t.Fatalf("normalizeJournalVersion left NUL/whitespace in %q", v)
			}
		}

		if v, err := parseDesktopVersionResponse([]byte(jsonRaw)); err == nil {
			if _, serr := release.ParseSemver(v); serr != nil {
				t.Fatalf("parseDesktopVersionResponse returned invalid semver %q: %v", v, serr)
			}
		}

		if exe, ok := parseRunCommandExe(runCmd); ok {
			if len(exe) > len(runCmd) {
				t.Fatalf("parseRunCommandExe grew output: %d -> %d", len(runCmd), len(exe))
			}
		}
		if isLegacyA4sxMeshRunValue(runCmd) {
			exe, ok := parseRunCommandExe(runCmd)
			if !ok || exe == "" {
				t.Fatalf("isLegacyA4sxMeshRunValue returned true with invalid exe %q/%v", exe, ok)
			}
			norm := strings.ReplaceAll(strings.TrimRight(exe, `\/`), `\`, "/")
			base := norm[strings.LastIndexByte(norm, '/')+1:]
			if !strings.EqualFold(base, "a4sx-mesh.exe") {
				t.Fatalf("isLegacyA4sxMeshRunValue accepted non-a4sx-mesh binary %q", exe)
			}
		}

		if toks, ok := parseSystemdExecStartTokens(execStart); ok {
			prevEnd := 0
			for _, tok := range toks {
				if tok.rawStart < prevEnd || tok.rawStart > tok.rawEnd || tok.rawEnd > len(execStart) {
					t.Fatalf("parseSystemdExecStartTokens invalid span [%d,%d] for len=%d (prevEnd=%d)", tok.rawStart, tok.rawEnd, len(execStart), prevEnd)
				}
				prevEnd = tok.rawEnd
			}
		}
	})
}

func TestManifestAndDesktopOversizedRejected(t *testing.T) {
	dir := t.TempDir()
	oversized := make([]byte, maxManifestBytes+1)
	for i := range oversized {
		oversized[i] = 'a'
	}
	mp := filepath.Join(dir, ManifestFileName)
	if err := os.WriteFile(mp, oversized, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	if _, err := ReadManifest(mp); err != ErrManifestInvalid {
		t.Fatalf("ReadManifest oversized = %v, want ErrManifestInvalid", err)
	}
	dp := filepath.Join(dir, DesktopInstallFileName)
	if err := os.WriteFile(dp, oversized, 0o600); err != nil {
		t.Fatalf("write desktop-install: %v", err)
	}
	if _, err := ReadDesktopInstall(dp); err != ErrManifestInvalid {
		t.Fatalf("ReadDesktopInstall oversized = %v, want ErrManifestInvalid", err)
	}
}
