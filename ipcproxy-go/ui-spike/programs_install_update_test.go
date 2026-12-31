package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

type fakeProgramExecutor struct {
	terminalCalls [][]string
	terminalCWDs  []string
	terminalExes  []string
	urlCalls      []string
	terminalErr   error
	urlErr        error
}

func (f *fakeProgramExecutor) OpenVisibleTerminal(dir, exe string, args []string) error {
	f.terminalCWDs = append(f.terminalCWDs, dir)
	f.terminalExes = append(f.terminalExes, exe)
	call := make([]string, 0, len(args)+1)
	call = append(call, exe)
	call = append(call, args...)
	f.terminalCalls = append(f.terminalCalls, call)
	return f.terminalErr
}

func (f *fakeProgramExecutor) OpenOfficialURL(rawURL string) error {
	f.urlCalls = append(f.urlCalls, rawURL)
	return f.urlErr
}

func withPart2TestSeams(t *testing.T, fn func(exec *fakeProgramExecutor)) {
	t.Helper()
	origFlag := programsInstallUpdateEnabledFn
	origRand := programRandReadFn
	origNow := programNowFn
	origGOOS := programGOOSFn
	origLookPath := programLookPathFn
	origStat := programStatFileFn
	origSys32 := programSystem32DirFn
	origHome := programUserHomeDirFn
	origElevated := programIsElevatedFn
	origEnv := programEnvironFn
	origExec := programExecutor

	fake := &fakeProgramExecutor{}
	programsInstallUpdateEnabledFn = func() bool { return true }
	programGOOSFn = func() string { return "windows" }
	programLookPathFn = func(name string) (string, error) {
		switch strings.ToLower(name) {
		case "winget.exe", "winget":
			return `C:\Users\alice\AppData\Local\Microsoft\WindowsApps\winget.exe`, nil
		case "npm.cmd", "npm":
			return `C:\Program Files\nodejs\npm.cmd`, nil
		case "claude":
			return `C:\Users\alice\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode\claude.exe`, nil
		case "codex":
			return `C:\Users\alice\AppData\Roaming\npm\codex.cmd`, nil
		case "opencode":
			return `C:\Users\alice\.opencode\bin\opencode.exe`, nil
		case "grok":
			return `C:\Users\alice\.grok\bin\grok.exe`, nil
		default:
			return "", errors.New("not found: " + name)
		}
	}
	programUserHomeDirFn = func() (string, error) { return `C:\Users\alice`, nil }
	programSystem32DirFn = func() string { return `C:\Windows\System32` }
	programStatFileFn = func(p string) bool {
		switch strings.ToLower(p) {
		case `c:\program files\nodejs\node.exe`,
			`c:\program files\nodejs\node_modules\npm\bin\npm-cli.js`,
			`c:\windows\system32\cmd.exe`:
			return true
		default:
			return false
		}
	}
	programIsElevatedFn = func() bool { return false }
	programEnvironFn = func() []string {
		return []string{
			"PATH=C:\\Windows\\System32",
			"USERPROFILE=C:\\Users\\alice",
			"A4SX_CELL_KEY=secret-cell-key",
			"AMDX_SESSION_TOKEN=secret-token",
			"OPENAI_API_KEY=sk-secret",
			"ANTHROPIC_API_KEY=sk-ant-secret",
		}
	}
	programExecutor = fake
	fixedNow := time.Date(2026, 12, 27, 14, 0, 0, 0, time.UTC)
	programNowFn = func() time.Time { return fixedNow }

	defer func() {
		programsInstallUpdateEnabledFn = origFlag
		programRandReadFn = origRand
		programNowFn = origNow
		programGOOSFn = origGOOS
		programLookPathFn = origLookPath
		programStatFileFn = origStat
		programSystem32DirFn = origSys32
		programUserHomeDirFn = origHome
		programIsElevatedFn = origElevated
		programEnvironFn = origEnv
		programExecutor = origExec
	}()
	fn(fake)
}

func TestProgramsPart2_DefaultFlagOFF(t *testing.T) {
	t.Setenv(ProgramsInstallUpdateEnv, "")
	if ProgramsInstallUpdateEnabled() {
		t.Fatal("A4SX_PROGRAMS_INSTALL_UPDATE must default to false")
	}
	ui := &UI{}
	plan := ui.PlanProgramAction("claude-code", ProgramActionInstall, "")
	if plan.OK || plan.Enabled {
		t.Fatalf("expected PlanProgramAction disabled by default, got %+v", plan)
	}
	res := ui.RunConfirmedProgramAction("any-token")
	if res.OK {
		t.Fatalf("expected RunConfirmedProgramAction disabled by default, got %+v", res)
	}
}

func TestProgramsPart2_A1_NoEnglishSentenceAsCommand(t *testing.T) {
	for _, entry := range builtinProgramInstallManifest {
		for osName, plat := range entry.Platforms {
			routes := append([]ProgramInstallRoute{plat.Primary}, plat.Alternatives...)
			for _, r := range routes {
				for _, cmd := range []string{r.InstallCmd, r.UpdateCmd} {
					low := strings.ToLower(cmd)
					if strings.Contains(low, "managed by") || strings.Contains(low, "auto-updater") {
						t.Errorf("%s/%s has English sentence as command: %q", entry.ID, osName, cmd)
					}
				}
				if r.Mode == ProgramRouteModeTerminal && r.UpdateCmd == "" && len(r.UpdateArgv) > 0 {
					t.Errorf("%s/%s has UpdateArgv without UpdateCmd", entry.ID, osName)
				}
			}
		}
	}
}

func TestProgramsPart2_A2_CompatibilityWarningShownByDefault(t *testing.T) {
	withPart2TestSeams(t, func(_ *fakeProgramExecutor) {
		ui := &UI{}
		plan := ui.PlanProgramAction("claude-code", ProgramActionUpdate, "2.9.0")
		if !plan.OK {
			t.Fatalf("expected OK plan, got %+v", plan)
		}
		if plan.CompatibilityStatus != "unknown" {
			t.Fatalf("expected unknown compatibility status, got %q", plan.CompatibilityStatus)
		}
		if !strings.Contains(plan.CompatibilityWarning, "not been verified") {
			t.Fatalf("expected compatibility warning, got %q", plan.CompatibilityWarning)
		}
	})

	// Explicit tested range check.
	entry := ProgramManifestEntry{Name: "TestApp", TestedVersionRange: ">=1.0.0 <2.0.0"}
	if st, w := compareCompatibility(entry, "1.5.0"); st != "verified" || w != "" {
		t.Errorf("expected verified for 1.5.0, got %q / %q", st, w)
	}
	if st, w := compareCompatibility(entry, "2.1.0"); st != "incompatible" || !strings.Contains(w, "outside the tested range") {
		t.Errorf("expected incompatible for 2.1.0, got %q / %q", st, w)
	}
	if st, w := compareCompatibility(entry, ""); st != "unknown" || w == "" {
		t.Errorf("expected unknown for empty version, got %q / %q", st, w)
	}
}

func TestProgramsPart2_A3_SingleUseTokenExpiryAndRandFailure(t *testing.T) {
	withPart2TestSeams(t, func(exec *fakeProgramExecutor) {
		ui := &UI{}
		// Plan and execute once.
		plan := ui.PlanProgramAction("claude-code", ProgramActionInstall, "")
		if !plan.OK || plan.ConfirmationToken == "" {
			t.Fatalf("expected valid plan with token, got %+v", plan)
		}
		first := ui.RunConfirmedProgramAction(plan.ConfirmationToken)
		if !first.OK {
			t.Fatalf("expected first run to succeed, got %+v", first)
		}
		if len(exec.terminalCalls) != 1 {
			t.Fatalf("expected 1 terminal call, got %d", len(exec.terminalCalls))
		}
		// Replay must be rejected (single-use).
		replay := ui.RunConfirmedProgramAction(plan.ConfirmationToken)
		if replay.OK {
			t.Fatalf("expected replay token to be rejected, got %+v", replay)
		}
		// Unknown token rejected.
		unknown := ui.RunConfirmedProgramAction("deadbeef")
		if unknown.OK {
			t.Fatalf("expected unknown token to be rejected, got %+v", unknown)
		}
		// Expired token rejected.
		plan2 := ui.PlanProgramAction("claude-code", ProgramActionInstall, "")
		if !plan2.OK {
			t.Fatalf("expected plan2 OK, got %+v", plan2)
		}
		expiredAt := programNowFn().Add(PlanTokenTTL + time.Second)
		programNowFn = func() time.Time { return expiredAt }
		expRes := ui.RunConfirmedProgramAction(plan2.ConfirmationToken)
		if expRes.OK || !strings.Contains(strings.ToLower(expRes.Summary), "expired") {
			t.Fatalf("expected expired token rejection, got %+v", expRes)
		}
		// crypto/rand failure must refuse (no time-based fallback).
		programRandReadFn = func([]byte) (int, error) { return 0, errors.New("entropy error") }
		failPlan := ui.PlanProgramAction("claude-code", ProgramActionInstall, "")
		if failPlan.OK || failPlan.ConfirmationToken != "" {
			t.Fatalf("expected PlanProgramAction to refuse on crypto/rand failure, got %+v", failPlan)
		}
	})
}

func TestProgramsPart2_A4_StrictURLAllowlist(t *testing.T) {
	codex, ok := lookupManifestEntry("codex")
	if !ok {
		t.Fatal("missing codex manifest entry")
	}
	cases := []struct {
		url     string
		wantErr bool
	}{
		{"https://github.com/openai/codex", false},
		{"https://github.com/openai/codex/releases/latest", false},
		{"https://github.com/openai/codex-other", true},
		{"https://github.com/openai/codex-other/releases", true},
		{"https://user:pass@github.com/openai/codex", true},
		{"https://github.com:443/openai/codex", true},
		{"https://github.com:8443/openai/codex", true},
		{"http://github.com/openai/codex", true},
		{"https://evil.example.com/openai/codex", true},
		{"https://github.com/openai/codex/../evil", true},
	}
	for _, tc := range cases {
		err := ValidateOfficialHTTPSURL(codex, tc.url)
		if tc.wantErr && err == nil {
			t.Errorf("expected error for %q, got nil", tc.url)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("expected %q allowed, got %v", tc.url, err)
		}
	}
}

func TestProgramsPart2_A5_EmbeddedManifestURLsAndVerificationLabels(t *testing.T) {
	if len(builtinProgramInstallManifest) != 6 {
		t.Fatalf("expected 6 programs in embedded manifest, got %d", len(builtinProgramInstallManifest))
	}
	for _, entry := range builtinProgramInstallManifest {
		if err := ValidateOfficialHTTPSURL(entry, entry.OfficialURL); err != nil {
			t.Errorf("%s OfficialURL invalid: %v", entry.ID, err)
		}
		for osName, plat := range entry.Platforms {
			routes := append([]ProgramInstallRoute{plat.Primary}, plat.Alternatives...)
			for i, r := range routes {
				if err := ValidateOfficialHTTPSURL(entry, r.SourceURL); err != nil {
					t.Errorf("%s/%s route %d SourceURL invalid: %v", entry.ID, osName, i, err)
				}
				if r.RollbackURL != "" {
					if err := ValidateOfficialHTTPSURL(entry, r.RollbackURL); err != nil {
						t.Errorf("%s/%s route %d RollbackURL invalid: %v", entry.ID, osName, i, err)
					}
				}
				label := verificationHumanLabel(r.Verification, entry.Name)
				if strings.TrimSpace(label) == "" {
					t.Errorf("%s/%s route %d verification code %q has empty label", entry.ID, osName, i, r.Verification)
				}
				for _, txt := range []string{r.InstallCmd, r.UpdateCmd, r.RollbackText, strings.Join(r.InstallArgv, " "), strings.Join(r.UpdateArgv, " ")} {
					for _, u := range extractURLsFromText(txt) {
						if err := ValidateOfficialHTTPSURL(entry, u); err != nil {
							t.Errorf("%s/%s route %d URL in command %q rejected: %v", entry.ID, osName, i, u, err)
						}
					}
				}
			}
		}
	}
}

func TestProgramsPart2_B1_MatchInstallMethodOnUpdate(t *testing.T) {
	withPart2TestSeams(t, func(_ *fakeProgramExecutor) {
		ui := &UI{}
		// claude detected under WinGet -> update uses winget.
		pClaude := ui.PlanProgramAction("claude-code", ProgramActionUpdate, "")
		if !pClaude.OK || pClaude.InstallMethod != InstallMethodWinget || pClaude.Mode != ProgramRouteModeTerminal {
			t.Fatalf("expected winget update for claude-code, got %+v", pClaude)
		}
		// codex detected under npm -> update uses npm.
		pCodex := ui.PlanProgramAction("codex", ProgramActionUpdate, "")
		if !pCodex.OK || pCodex.InstallMethod != InstallMethodNPM || pCodex.Mode != ProgramRouteModeTerminal {
			t.Fatalf("expected npm update for codex, got %+v", pCodex)
		}
		// unknown binary path -> opens maker's official page instead of guessing.
		programLookPathFn = func(string) (string, error) { return `C:\custom\mystery\codex.exe`, nil }
		pUnknown := ui.PlanProgramAction("codex", ProgramActionUpdate, "")
		if !pUnknown.OK || pUnknown.Mode != ProgramRouteModeBrowserURL {
			t.Fatalf("expected browser_url fallback for unknown install method, got %+v", pUnknown)
		}
		// /windowsapps/ (Microsoft Store) must NOT be treated as winget.
		storePath := `C:\Program Files\WindowsApps\Anthropic.ClaudeCode_1.0\claude.exe`
		if got := DetectInstallMethod(storePath); got != InstallMethodUnknown {
			t.Fatalf("expected /windowsapps/ to return unknown, got %q", got)
		}
		programLookPathFn = func(string) (string, error) { return storePath, nil }
		pStore := ui.PlanProgramAction("claude-code", ProgramActionUpdate, "")
		if !pStore.OK || pStore.Mode != ProgramRouteModeBrowserURL || pStore.InstallMethod != InstallMethodUnknown {
			t.Fatalf("expected Microsoft Store install to open maker's page (not winget), got %+v", pStore)
		}
	})
}

func TestProgramsPart2_B2_FixedArgvHomeCwdScrubbedEnvAndNpmNodeCLI(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-specific cmd.exe / node.exe / npm-cli.js path handling")
	}
	withPart2TestSeams(t, func(exec *fakeProgramExecutor) {
		ui := &UI{}
		plan := ui.PlanProgramAction("codex", ProgramActionInstall, "")
		if !plan.OK || plan.CopyOnly {
			t.Fatalf("expected OK runnable plan, got %+v", plan)
		}
		res := ui.RunConfirmedProgramAction(plan.ConfirmationToken)
		if !res.OK {
			t.Fatalf("expected OK run, got %+v", res)
		}
		argv := exec.terminalCalls[0]
		if !strings.EqualFold(argv[0], `C:\Windows\System32\cmd.exe`) {
			t.Fatalf("expected System32 cmd.exe wrapper, got %q", argv[0])
		}
		if len(argv) < 6 || argv[1] != "/d" || argv[2] != "/k" || argv[3] != "call" {
			t.Fatalf("expected /d /k call keep-open args, got %v", argv)
		}
		if !strings.EqualFold(argv[4], `C:\Program Files\nodejs\node.exe`) {
			t.Fatalf("expected node.exe beside npm.cmd, got %q", argv[4])
		}
		if !strings.EqualFold(argv[5], `C:\Program Files\nodejs\node_modules\npm\bin\npm-cli.js`) {
			t.Fatalf("expected npm-cli.js as first arg to node.exe, got %q", argv[5])
		}
		if exec.terminalCWDs[0] != `C:\Users\alice` {
			t.Fatalf("expected home cwd, got %q", exec.terminalCWDs[0])
		}
		// Missing node.exe or npm-cli.js must fall back to CopyOnly in the plan step.
		programStatFileFn = func(p string) bool {
			return strings.EqualFold(p, `C:\Windows\System32\cmd.exe`)
		}
		if _, _, copyOnly, err := resolveProgramCommand([]string{"npm.cmd", "install", "-g", "@openai/codex"}); err != nil || !copyOnly {
			t.Fatalf("expected resolveProgramCommand copyOnly=true (err=nil) when node.exe/npm-cli.js missing, got copyOnly=%v err=%v", copyOnly, err)
		}
		missingPlan := ui.PlanProgramAction("codex", ProgramActionInstall, "")
		if !missingPlan.OK || !missingPlan.CopyOnly {
			t.Fatalf("expected PlanProgramAction CopyOnly=true when node.exe/npm-cli.js missing, got %+v", missingPlan)
		}
		// Explicitly refuse .ps1 executable path.
		programLookPathFn = func(string) (string, error) { return `C:\Program Files\nodejs\npm.ps1`, nil }
		if _, err := resolveExecutablePath("npm"); err == nil {
			t.Fatal("expected resolveExecutablePath to refuse .ps1")
		}
		// Check env scrubbing helper directly (status.OpenTerminal uses CreateEnvironmentBlock on Windows).
		scrubbed := scrubA4SXEnv(programEnvironFn())
		keptOpenAI, keptAnthropic := false, false
		for _, kv := range scrubbed {
			for _, bad := range []string{"A4SX_CELL_KEY", "AMDX_SESSION_TOKEN"} {
				if strings.HasPrefix(kv, bad+"=") {
					t.Errorf("a4sx env var leaked in scrubA4SXEnv: %q", bad)
				}
			}
			if strings.HasPrefix(kv, "OPENAI_API_KEY=") {
				keptOpenAI = true
			}
			if strings.HasPrefix(kv, "ANTHROPIC_API_KEY=") {
				keptAnthropic = true
			}
		}
		if !keptOpenAI || !keptAnthropic {
			t.Errorf("scrubA4SXEnv must preserve user's own API keys (keptOpenAI=%v keptAnthropic=%v)", keptOpenAI, keptAnthropic)
		}
		// Linux/macOS keep-open wrapper passes args positionally via /bin/sh -c without concatenation.
		programGOOSFn = func() string { return "linux" }
		programLookPathFn = func(string) (string, error) { return "/usr/bin/npm", nil }
		unixExe, unixArgs, unixCopyOnly, unixErr := resolveProgramCommand([]string{"npm", "install", "-g", "@openai/codex"})
		if unixErr != nil || unixCopyOnly {
			t.Fatalf("unexpected linux resolveProgramCommand result: copyOnly=%v err=%v", unixCopyOnly, unixErr)
		}
		if unixExe != "/bin/sh" {
			t.Fatalf("expected /bin/sh on linux/macOS, got %q", unixExe)
		}
		if len(unixArgs) != 7 || unixArgs[0] != "-c" || unixArgs[1] != `"$@"; echo; echo "Press Enter to close."; read _` || unixArgs[2] != "a4sx" || unixArgs[3] != "/usr/bin/npm" {
			t.Fatalf("unexpected linux/macOS wrapper args: %#v", unixArgs)
		}
	})
}

func TestProgramsPart2_MetacharPathFallsBackToCopyOnly(t *testing.T) {
	for _, bad := range []string{"&", "<", ">", "(", ")", "@", "^", "|", "%", "!", `"`, ",", ";", "="} {
		withPart2TestSeams(t, func(exec *fakeProgramExecutor) {
			badDir := `C:\Program Files\node` + bad + `js`
			programLookPathFn = func(name string) (string, error) {
				if strings.ToLower(name) == "winget.exe" || strings.ToLower(name) == "winget" {
					return badDir + `\winget.exe`, nil
				}
				return "", errors.New("not found")
			}
			ui := &UI{}
			plan := ui.PlanProgramAction("claude-code", ProgramActionInstall, "")
			if !plan.OK {
				t.Fatalf("char %q: expected OK plan, got %+v", bad, plan)
			}
			if !plan.CopyOnly {
				t.Errorf("char %q: expected CopyOnly=true for path with cmd metacharacter, got %+v", bad, plan)
			}
			res := ui.RunConfirmedProgramAction(plan.ConfirmationToken)
			if res.OK || !res.CopyOnly || len(exec.terminalCalls) != 0 {
				t.Errorf("char %q: expected terminal launch blocked with CopyOnly=true, got %+v (calls=%d)", bad, res, len(exec.terminalCalls))
			}
		})
	}
}

func TestProgramsPart2_UnpinnedUpdateKeepsCompatibilityWarning(t *testing.T) {
	entry := ProgramManifestEntry{Name: "TestApp", TestedVersionRange: ">=1.0.0 <2.0.0"}
	if st, w := compareCompatibilityForPlan(entry, "1.5.0", false); st != "unknown" || w == "" {
		t.Fatalf("unpinned update must keep compatibility warning (not verified), got %q / %q", st, w)
	}
	if st, w := compareCompatibilityForPlan(entry, "1.5.0", true); st != "verified" || w != "" {
		t.Fatalf("pinned update within tested range should be verified, got %q / %q", st, w)
	}
	if routePinsVersion([]string{"winget.exe", "upgrade", "--source", "winget", "--id", "Anthropic.ClaudeCode", "-e"}, "winget upgrade --source winget --id Anthropic.ClaudeCode -e", "1.5.0") {
		t.Fatal("winget upgrade without --version must not be treated as pinned")
	}
	if !routePinsVersion([]string{"winget.exe", "install", "--source", "winget", "--id", "Anthropic.ClaudeCode", "-e", "--version", "1.5.0"}, "winget install --source winget --id Anthropic.ClaudeCode -e --version 1.5.0", "1.5.0") {
		t.Fatal("winget install with --version 1.5.0 should be treated as pinned")
	}
	if routePinsVersion([]string{"npm.cmd", "install", "-g", "@openai/codex@latest"}, "npm install -g @openai/codex@latest", "1.5.0") {
		t.Fatal("@latest must not be treated as pinned")
	}
}

func TestProgramsPart2_GuardedOpenVisibleTerminal(t *testing.T) {
	if !visibleTerminalTestEnabled && os.Getenv("A4SX_TEST_VISIBLE_TERMINAL") != "1" {
		t.Skip("set A4SX_TEST_VISIBLE_TERMINAL=1 on a desktop session to open a harmless visible terminal window")
	}
	if runtime.GOOS == "linux" && strings.TrimSpace(os.Getenv("DISPLAY")) == "" && strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) == "" {
		t.Skip("headless Linux session (no DISPLAY/WAYLAND_DISPLAY)")
	}
	tmpDir, err := os.MkdirTemp(os.TempDir(), "a4sx-vis-term-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	dir := filepath.Join(tmpDir, "dir with space")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	outFile := filepath.Join(dir, "terminal-out.txt")
	wantArg := "second arg with space"
	var exe string
	var args []string
	switch runtime.GOOS {
	case "windows":
		srcFile := filepath.Join(dir, "writearg.go")
		helperExe := filepath.Join(dir, "writearg.exe")
		src := "package main\nimport \"os\"\nfunc main(){ if len(os.Args)>=3 { _ = os.WriteFile(os.Args[1], []byte(os.Args[2]), 0o600) } }\n"
		if err := os.WriteFile(srcFile, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		buildCmd := exec.Command("go", "build", "-o", helperExe, srcFile)
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("go build helper failed: %v\n%s", err, string(out))
		}
		exe = helperExe
		args = []string{outFile, wantArg}
	default:
		exe = "/bin/sh"
		args = []string{"-c", `"$@"`, "a4sx", "/bin/sh", "-c", `printf '%s' "$2" > "$1"`, "a4sx", outFile, wantArg}
	}
	undo := install.AllowProgramInTests(exe)
	defer undo()
	if err := status.OpenTerminalScrubbed(dir, exe, args); err != nil {
		t.Fatalf("status.OpenTerminalScrubbed failed: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(outFile); err == nil {
			if string(b) != wantArg {
				t.Fatalf("output file content = %q, want %q", string(b), wantArg)
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s to be written", outFile)
}

func TestProgramsPart2_B3_ElevatedCopyOnly(t *testing.T) {
	withPart2TestSeams(t, func(exec *fakeProgramExecutor) {
		programIsElevatedFn = func() bool { return true }
		ui := &UI{}
		plan := ui.PlanProgramAction("claude-code", ProgramActionInstall, "")
		if !plan.OK || !plan.IsElevated || !plan.CopyOnly || plan.ElevatedWarning == "" {
			t.Fatalf("expected elevated copy-only warning plan, got %+v", plan)
		}
		res := ui.RunConfirmedProgramAction(plan.ConfirmationToken)
		if res.OK || !res.CopyOnly || len(exec.terminalCalls) != 0 {
			t.Fatalf("expected elevated terminal spawn to be blocked with copy-only, got %+v (calls=%d)", res, len(exec.terminalCalls))
		}
	})
}

func TestProgramsPart2_B4_B6_B7_WingetSourceNoVersionNoPipedScripts(t *testing.T) {
	for _, entry := range builtinProgramInstallManifest {
		for osName, plat := range entry.Platforms {
			routes := append([]ProgramInstallRoute{plat.Primary}, plat.Alternatives...)
			for _, r := range routes {
				if r.IsPipedScript {
					t.Errorf("%s/%s has IsPipedScript=true (B7 violation)", entry.ID, osName)
				}
				for _, txt := range []string{r.InstallCmd, r.UpdateCmd, strings.Join(r.InstallArgv, " "), strings.Join(r.UpdateArgv, " ")} {
					if containsPipedScript(txt) {
						t.Errorf("%s/%s contains piped remote script (B7): %q", entry.ID, osName, txt)
					}
					if strings.Contains(txt, "<version>") {
						t.Errorf("%s/%s contains <version> in runnable command (B6): %q", entry.ID, osName, txt)
					}
					if strings.Contains(strings.ToLower(txt), "winget") && !strings.Contains(txt, "--source winget") && !strings.Contains(txt, "--source, winget") {
						// Check argv form separately below.
						if strings.Contains(txt, "winget install") || strings.Contains(txt, "winget upgrade") {
							t.Errorf("%s/%s winget command missing --source winget (B4): %q", entry.ID, osName, txt)
						}
					}
				}
				for _, argv := range [][]string{r.InstallArgv, r.UpdateArgv} {
					if len(argv) > 0 && strings.Contains(strings.ToLower(argv[0]), "winget") {
						hasSrc := false
						for i := 0; i < len(argv)-1; i++ {
							if argv[i] == "--source" && argv[i+1] == "winget" {
								hasSrc = true
								break
							}
						}
						if !hasSrc {
							t.Errorf("%s/%s winget argv missing --source winget (B4): %v", entry.ID, osName, argv)
						}
					}
				}
			}
		}
	}
}

func TestProgramsPart2_C_ExactHonestWordingAndOpenCodeURL(t *testing.T) {
	if got := verificationHumanLabel(VerifyWingetSHA256, "Claude Code"); got != "WinGet compares the download with the SHA-256 in its package list." {
		t.Errorf("winget wording mismatch: %q", got)
	} else if strings.Contains(got, "Authenticode") {
		t.Errorf("winget wording must not claim Authenticode: %q", got)
	}
	if got := verificationHumanLabel(VerifyInstallerOS, "Antigravity"); got != "Windows may show the publisher when you open it. Check that it's the maker." {
		t.Errorf("installer wording mismatch: %q", got)
	}
	if got := verificationHumanLabel(VerifyNPMChecksum, "Codex"); got != "npm compares the package with the checksum from the registry it is set to use. The package may run its own install steps." {
		t.Errorf("npm wording mismatch: %q", got)
	}
	if got := verificationHumanLabel(VerifySelfUpdater, "OpenCode"); got != "OpenCode updates itself; a4sx doesn't check the download." {
		t.Errorf("opencode self-updater wording mismatch: %q", got)
	}
	if got := verificationHumanLabel(VerifySelfUpdater, "Grok Build"); got != "Grok Build updates itself; a4sx doesn't check the download." {
		t.Errorf("grok self-updater wording mismatch: %q", got)
	}
	opencode, ok := lookupManifestEntry("opencode")
	if !ok || opencode.OfficialURL != "https://opencode.ai/product" {
		t.Errorf("expected opencode OfficialURL https://opencode.ai/product, got %q", opencode.OfficialURL)
	}
	// Ensure removed wording does not appear in source.
	srcBytes, err := os.ReadFile("programs_install_update.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(srcBytes), "Redirects to non-allowlisted hosts are rejected") {
		t.Error("removed redirect wording must not appear in programs_install_update.go")
	}
}

func TestProgramsPart2_RunningCellWarning(t *testing.T) {
	withPart2TestSeams(t, func(_ *fakeProgramExecutor) {
		ui := &UI{
			snap: &status.Snapshot{
				Proxies: map[string]status.ProxyStatus{
					"c3": {Reachable: true, Mesh: "up"},
					"c6": {Reachable: true, Mesh: "stopped"},
					"c7": {Reachable: false, Mesh: "up"},
				},
				Cells: []any{
					map[string]any{"name": "c1", "harness": "claude-code", "local": map[string]any{"state": "running"}},
					map[string]any{"name": "c2", "harness": "claude", "local": map[string]any{"state": "running"}},
					map[string]any{"name": "c3", "harness": "claude-code", "local": map[string]any{"state": "stopped"}},
					map[string]any{"name": "c4", "harness": "claude-code", "local": map[string]any{"state": "stopped"}},
					map[string]any{"name": "c5", "harness": "claude"},
					map[string]any{"name": "c6", "harness": "claude-code"},
					map[string]any{"name": "c7", "harness": "claude-code"},
					map[string]any{"name": "c8", "harness": "codex", "local": map[string]any{"state": "running"}},
					map[string]any{"name": "c9", "harness": "codex", "local": map[string]any{"state": "stopped"}},
				},
			},
		}
		counts, _ := ui.countCellsByProgram()
		if counts["claude-code"] != 3 {
			t.Fatalf("expected 3 running claude-code cells (2 local running + 1 reachable proxy), got %d (%v)", counts["claude-code"], counts)
		}
		if counts["codex"] != 1 {
			t.Fatalf("expected 1 running codex cell, got %d (%v)", counts["codex"], counts)
		}
		plan := ui.PlanProgramAction("claude-code", ProgramActionUpdate, "")
		if !plan.OK {
			t.Fatalf("expected OK plan, got %+v", plan)
		}
		if plan.RunningCells != 3 {
			t.Fatalf("expected 3 running cells, got %d", plan.RunningCells)
		}
		want := "a4sx won't close them, but the installer may. Finish your work there first."
		if !strings.Contains(plan.RunningCellWarning, "3 cells are currently running") || !strings.Contains(plan.RunningCellWarning, want) {
			t.Fatalf("unexpected running cell warning: %q", plan.RunningCellWarning)
		}
	})
}

func TestProgramsPart2_B5_NotExposedInInternalPackages(t *testing.T) {
	// Ensure neither PlanProgramAction nor RunConfirmedProgramAction is referenced under ../internal.
	root := filepath.Join("..", "internal")
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		s := string(data)
		if strings.Contains(s, "PlanProgramAction") || strings.Contains(s, "RunConfirmedProgramAction") {
			t.Errorf("Part 2 UI-only method leaked into internal package: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
