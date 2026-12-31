package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

type fakeFileInfo struct {
	name string
	dir  bool
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 1 }
func (f fakeFileInfo) Mode() fs.FileMode  { return 0o644 }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.dir }
func (f fakeFileInfo) Sys() any           { return nil }

type fakeDirEntry struct {
	name string
	dir  bool
}

func (e fakeDirEntry) Name() string               { return e.name }
func (e fakeDirEntry) IsDir() bool                { return e.dir }
func (e fakeDirEntry) Type() fs.FileMode          { return fs.ModeDir }
func (e fakeDirEntry) Info() (fs.FileInfo, error) { return fakeFileInfo{name: e.name, dir: e.dir}, nil }

func findProgramByID(t *testing.T, snap ProgramsLiveSnapshot, id string) ProgramLiveEntry {
	t.Helper()
	for _, p := range snap.Programs {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("program %q not found in snapshot", id)
	return ProgramLiveEntry{}
}

func TestProgramsLiveSwitchDefaultOff(t *testing.T) {
	cases := []struct {
		name string
		val  string
		set  bool
		want bool
	}{
		{"unset", "", false, true},
		{"empty", "", true, true},
		{"zero", "0", true, false},
		{"false", "false", true, false},
		{"no", " No ", true, false},
		{"off", "OFF", true, false},
		{"yes", "yes", true, true},
		{"one", "1", true, true},
		{"true lower", "true", true, true},
		{"true upper", "TRUE", true, true},
		{"true trimmed", " True ", true, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.set {
				t.Setenv(envAppProgramsLive, tc.val)
			} else {
				t.Setenv(envAppProgramsLive, "")
				_ = os.Unsetenv(envAppProgramsLive)
			}
			if got := programsLiveEnabled(); got != tc.want {
				t.Fatalf("programsLiveEnabled() = %v, want %v", got, tc.want)
			}
		})
	}

	// Switched off: UI.Info() reports false and GetProgramsLiveStatus() does zero scanner calls.
	t.Setenv(envAppProgramsLive, "0")

	scannerCalled := false
	u := &UI{
		programsLiveScannerFn: func() *ProgramsLiveScanner {
			scannerCalled = true
			return NewProgramsLiveScanner(ProgramsLiveEnv{
				IsElevated:    func() bool { return false },
				CurrentUserID: func() string { return "u1" },
				ListProcesses: func(context.Context) ([]ProcSample, error) {
					t.Error("ListProcesses must not be called when A4SX_APP_PROGRAMS_LIVE is off")
					return nil, nil
				},
			})
		},
	}
	if got, _ := u.Info()["programs_live"].(bool); got {
		t.Fatal("UI.Info()[\"programs_live\"] = true, want false when switched off")
	}
	snap := u.GetProgramsLiveStatus()
	if snap.Enabled {
		t.Fatal("GetProgramsLiveStatus().Enabled = true when switch is off")
	}
	if scannerCalled {
		t.Fatal("scanner was invoked while A4SX_APP_PROGRAMS_LIVE was off")
	}
	if len(snap.Programs) != 0 {
		t.Fatalf("expected 0 programs when off, got %d", len(snap.Programs))
	}

	// On without any setting. That alone switches neither Restart nor Update on.
	_ = os.Unsetenv(envAppProgramsLive)
	t.Setenv(envAppProgramsRestart, "")
	t.Setenv("A4SX_APP_PROGRAMS_UPDATE", "")
	for _, k := range []string{"programs_restart", "programs_update"} {
		if on, _ := u.Info()[k].(bool); on {
			t.Errorf("UI.Info()[%q] = true without its own switch", k)
		}
	}
	if got, _ := u.Info()["programs_live"].(bool); !got {
		t.Fatal("UI.Info()[\"programs_live\"] = false, want true without a setting")
	}
}

func TestProgramsLiveAntigravityWindowsIgnoresElectronVersionFile(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("builds real Windows paths in a folder of this computer")
	}
	tmp := t.TempDir()
	localAppData := filepath.Join(tmp, "LocalAppData")
	agyDir := filepath.Join(localAppData, "Programs", "antigravity")
	agyExe := filepath.Join(agyDir, "Antigravity.exe")
	agyCLI := filepath.Join(agyDir, "bin", "agy.cmd")
	pendingDir := filepath.Join(localAppData, "antigravity-updater", "pending")
	pendingJSON := filepath.Join(pendingDir, "update-info.json")

	if err := os.MkdirAll(filepath.Join(agyDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pendingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agyExe, []byte("MZ"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Electron runtime version trap file right next to Antigravity.exe!
	if err := os.WriteFile(filepath.Join(agyDir, "version"), []byte("44.9.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agyCLI, []byte("@echo off\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	makeScanner := func() *ProgramsLiveScanner {
		return NewProgramsLiveScanner(ProgramsLiveEnv{
			IsElevated:    func() bool { return false },
			GOOS:          "windows",
			HomeDir:       tmp,
			LocalAppData:  localAppData,
			ProgramFiles:  filepath.Join(tmp, "ProgramFiles"),
			CurrentUserID: func() string { return "S-1-5-21-1001" },
			ListProcesses: func(context.Context) ([]ProcSample, error) { return nil, nil },
			LookPath:      func(string) (string, error) { return "", errors.New("not found") },
			IsWritable:    func(string) bool { return true },
			ReadExeVersion: func(p string) (string, error) {
				if strings.EqualFold(filepath.Clean(p), filepath.Clean(agyExe)) {
					return "2.43.1", nil
				}
				return "", nil
			},
			RunCommand: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if strings.EqualFold(filepath.Clean(name), filepath.Clean(agyCLI)) && len(args) == 1 && args[0] == "--version" {
					return []byte("agy 1.6.5\n"), nil
				}
				return nil, errors.New("unexpected command")
			},
			ReadAppx: func(context.Context, string) (ProgramMSIXInfo, bool, error) {
				return ProgramMSIXInfo{}, false, nil
			},
		})
	}

	// Case 1: newer staged update 2.44.0 > installed 2.43.1.
	if err := os.WriteFile(pendingJSON, []byte(`{"version":"2.44.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	snap := makeScanner().Scan(context.Background(), nil, true)
	agy := findProgramByID(t, snap, "antigravity")
	if !agy.Installed {
		t.Fatal("antigravity should be Installed=true")
	}
	if agy.Version != "2.43.1" {
		t.Fatalf("antigravity Version = %q, want %q (must ignore Electron 44.9.1 file!)", agy.Version, "2.43.1")
	}
	if agy.StagedUpdateVersion != "2.44.0" {
		t.Fatalf("StagedUpdateVersion = %q, want %q", agy.StagedUpdateVersion, "2.44.0")
	}
	if agy.CompanionCLI == nil || !agy.CompanionCLI.Installed || agy.CompanionCLI.Name != "agy" || agy.CompanionCLI.Version != "1.6.5" {
		t.Fatalf("unexpected companion CLI: %+v", agy.CompanionCLI)
	}

	// Case 2: staged version equal to installed (2.43.1) -> StagedUpdateVersion MUST be empty.
	if err := os.WriteFile(pendingJSON, []byte(`{"version":"2.43.1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	snapEq := makeScanner().Scan(context.Background(), nil, true)
	agyEq := findProgramByID(t, snapEq, "antigravity")
	if agyEq.StagedUpdateVersion != "" {
		t.Fatalf("StagedUpdateVersion = %q when staged == installed, want empty", agyEq.StagedUpdateVersion)
	}
}

func TestProgramsLiveMacOSBundleIDBeatsAppName(t *testing.T) {
	const grokNamedCursorBundle = "/Applications/Grok Build.app"
	const plistPath = grokNamedCursorBundle + "/Contents/Info.plist"
	const cursorPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>com.todesktop.230313mzl4w4u92</string>
	<key>CFBundleName</key>
	<string>Cursor</string>
	<key>CFBundleShortVersionString</key>
	<string>3.36.19</string>
</dict>
</plist>`

	scanner := NewProgramsLiveScanner(ProgramsLiveEnv{
		IsElevated:    func() bool { return false },
		GOOS:          "darwin",
		HomeDir:       "/Users/alice",
		AppBundleDirs: []string{"/Applications"},
		CurrentUserID: func() string { return "501" },
		ReadDir: func(dir string) ([]fs.DirEntry, error) {
			if dir == "/Applications" {
				return []fs.DirEntry{fakeDirEntry{name: "Grok Build.app", dir: true}}, nil
			}
			return nil, os.ErrNotExist
		},
		ReadFile: func(p string) ([]byte, error) {
			if p == plistPath {
				return []byte(cursorPlist), nil
			}
			return nil, os.ErrNotExist
		},
		Stat:       func(string) (fs.FileInfo, error) { return nil, os.ErrNotExist },
		IsWritable: func(p string) bool { return p == grokNamedCursorBundle },
		LookPath: func(name string) (string, error) {
			if name == "cursor-agent" {
				return "/usr/local/bin/cursor-agent", nil
			}
			return "", errors.New("not found")
		},
		EvalSymlinks: func(p string) (string, error) { return p, nil },
		RunCommand: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "/usr/local/bin/cursor-agent" && len(args) == 1 && args[0] == "--version" {
				return []byte("cursor-agent 2026.12.23\n"), nil
			}
			return nil, errors.New("unexpected command")
		},
		ListProcesses: func(context.Context) ([]ProcSample, error) {
			return []ProcSample{
				{
					PID:               410,
					ParentPID:         1,
					OwnerID:           "501",
					StartTimeUnixNano: 1700000000000000000,
					ExePath:           grokNamedCursorBundle + "/Contents/MacOS/Cursor",
					MemoryBytes:       600 * 1024 * 1024,
					MemoryMetric:      "phys_footprint",
				},
			}, nil
		},
	})

	snap := scanner.Scan(context.Background(), nil, true)
	cursor := findProgramByID(t, snap, "cursor")
	grok := findProgramByID(t, snap, "grok")

	if !cursor.Installed || !cursor.Running {
		t.Fatalf("cursor should be installed and running: %+v", cursor)
	}
	if cursor.Version != "3.36.19" {
		t.Fatalf("cursor Version = %q, want %q", cursor.Version, "3.36.19")
	}
	if cursor.BundleID != bundleIDCursor {
		t.Fatalf("cursor BundleID = %q, want %q", cursor.BundleID, bundleIDCursor)
	}
	if cursor.BundlePath != grokNamedCursorBundle {
		t.Fatalf("cursor BundlePath = %q, want %q", cursor.BundlePath, grokNamedCursorBundle)
	}
	if !cursor.WritableByUser {
		t.Fatal("cursor WritableByUser = false, want true")
	}
	if cursor.CompanionCLI == nil || !cursor.CompanionCLI.Installed || cursor.CompanionCLI.Name != "cursor-agent" || cursor.CompanionCLI.Version != "2026.12.23" || !cursor.CompanionCLI.SupportsResume {
		t.Fatalf("unexpected cursor CompanionCLI: %+v", cursor.CompanionCLI)
	}
	if grok.Installed || grok.Running {
		t.Fatalf("Grok Build.app (Cursor bundle ID) must NEVER be reported as grok: %+v", grok)
	}
}

func TestProgramsLiveOpenCodeNeverStartsService(t *testing.T) {
	runTest := func(t *testing.T, withServiceProc bool) ProgramLiveEntry {
		t.Helper()
		var invoked [][]string
		var procs []ProcSample
		if withServiceProc {
			procs = append(procs, ProcSample{
				PID:          777,
				ParentPID:    1,
				OwnerID:      "501",
				ExePath:      "/opt/homebrew/bin/opencode",
				CommandLine:  "/opt/homebrew/bin/opencode serve --service --port 49374",
				MemoryBytes:  180 * 1024 * 1024,
				MemoryMetric: "phys_footprint",
			})
		}
		scanner := NewProgramsLiveScanner(ProgramsLiveEnv{
			IsElevated:    func() bool { return false },
			GOOS:          "darwin",
			HomeDir:       "/Users/alice",
			AppBundleDirs: []string{"/Applications"},
			CurrentUserID: func() string { return "501" },
			ReadDir:       func(string) ([]fs.DirEntry, error) { return nil, os.ErrNotExist },
			ReadFile:      func(string) ([]byte, error) { return nil, os.ErrNotExist },
			Stat:          func(string) (fs.FileInfo, error) { return nil, os.ErrNotExist },
			IsWritable:    func(string) bool { return true },
			LookPath: func(name string) (string, error) {
				if name == "opencode" {
					return "/opt/homebrew/bin/opencode", nil
				}
				return "", errors.New("not found")
			},
			EvalSymlinks:  func(p string) (string, error) { return p, nil },
			ListProcesses: func(context.Context) ([]ProcSample, error) { return procs, nil },
			RunCommand: func(_ context.Context, name string, args ...string) ([]byte, error) {
				call := append([]string{name}, args...)
				invoked = append(invoked, call)
				for _, a := range args {
					la := strings.ToLower(a)
					if la == "api" || la == "service" {
						t.Fatalf("forbidden opencode subcommand invoked: %v", call)
					}
				}
				if name == "/opt/homebrew/bin/opencode" && len(args) == 1 && args[0] == "--version" {
					return []byte("opencode 2.7.0\n"), nil
				}
				return nil, errors.New("unexpected command")
			},
		})
		snap := scanner.Scan(context.Background(), nil, true)
		oc := findProgramByID(t, snap, "opencode")
		if len(invoked) != 1 || invoked[0][1] != "--version" {
			t.Fatalf("expected only opencode --version to be called, got %v", invoked)
		}
		return oc
	}

	ocOff := runTest(t, false)
	if !ocOff.Installed || ocOff.Version != "2.7.0" {
		t.Fatalf("unexpected opencode (no service): %+v", ocOff)
	}
	if ocOff.SharedServiceRunning {
		t.Fatal("SharedServiceRunning = true when no opencode serve --service process exists")
	}
	if ocOff.Running {
		t.Fatal("Running = true when no opencode process exists")
	}

	ocOn := runTest(t, true)
	if !ocOn.SharedServiceRunning || !ocOn.Running {
		t.Fatalf("expected SharedServiceRunning=true and Running=true, got %+v", ocOn)
	}
	if len(ocOn.Notes) == 0 {
		t.Fatal("expected factual note when OpenCode shared service is running")
	}
}

func TestProgramsLiveWholeTreeMemoryCurrentUserOnly(t *testing.T) {
	const agyBundle = "/Applications/Antigravity.app"
	const agyPlist = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
	<key>CFBundleIdentifier</key><string>com.google.antigravity</string>
	<key>CFBundleShortVersionString</key><string>2.43.1</string>
</dict></plist>`

	const mb = uint64(1024 * 1024)
	procs := []ProcSample{
		// Current user (501): root + renderer + language_server + grandchild powershell + launchd-reparented helper
		{PID: 100, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1001, ExePath: agyBundle + "/Contents/MacOS/Antigravity", MemoryBytes: 150 * mb, MemoryMetric: "phys_footprint"},
		{PID: 101, ParentPID: 100, OwnerID: "501", StartTimeUnixNano: 1002, ExePath: agyBundle + "/Contents/Frameworks/Antigravity Helper.app/Contents/MacOS/Antigravity Helper", CommandLine: "--type=renderer", MemoryBytes: 400 * mb, MemoryMetric: "phys_footprint"},
		{PID: 102, ParentPID: 100, OwnerID: "501", StartTimeUnixNano: 1003, ExePath: agyBundle + "/Contents/Resources/bin/language_server", MemoryBytes: 1400 * mb, MemoryMetric: "phys_footprint"},
		{PID: 103, ParentPID: 102, OwnerID: "501", StartTimeUnixNano: 1004, ExePath: "/usr/local/bin/powershell", CommandLine: "powershell -NoLogo", MemoryBytes: 200 * mb, MemoryMetric: "phys_footprint"},
		{PID: 104, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1005, ExePath: agyBundle + "/Contents/Resources/bin/reparented_helper", MemoryBytes: 100 * mb, MemoryMetric: "phys_footprint"},

		// OTHER OS user (502): MUST be 100% excluded!
		{PID: 900, ParentPID: 1, OwnerID: "502", StartTimeUnixNano: 2001, ExePath: agyBundle + "/Contents/MacOS/Antigravity", MemoryBytes: 9000 * mb, MemoryMetric: "phys_footprint"},
		{PID: 901, ParentPID: 1, OwnerID: "502", StartTimeUnixNano: 2002, ExePath: "/Users/bob/.local/bin/claude", MemoryBytes: 500 * mb, MemoryMetric: "phys_footprint"},
	}

	scanner := NewProgramsLiveScanner(ProgramsLiveEnv{
		IsElevated:    func() bool { return false },
		GOOS:          "darwin",
		HomeDir:       "/Users/alice",
		AppBundleDirs: []string{"/Applications"},
		CurrentUserID: func() string { return "501" },
		ReadDir: func(dir string) ([]fs.DirEntry, error) {
			if dir == "/Applications" {
				return []fs.DirEntry{fakeDirEntry{name: "Antigravity.app", dir: true}}, nil
			}
			return nil, os.ErrNotExist
		},
		ReadFile: func(p string) ([]byte, error) {
			if p == agyBundle+"/Contents/Info.plist" {
				return []byte(agyPlist), nil
			}
			return nil, os.ErrNotExist
		},
		Stat:          func(string) (fs.FileInfo, error) { return nil, os.ErrNotExist },
		IsWritable:    func(string) bool { return true },
		LookPath:      func(string) (string, error) { return "", errors.New("not found") },
		ListProcesses: func(context.Context) ([]ProcSample, error) { return procs, nil },
		RunCommand:    func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("none") },
	})

	snap := scanner.Scan(context.Background(), nil, true)
	agy := findProgramByID(t, snap, "antigravity")
	claude := findProgramByID(t, snap, "claude-code")

	wantMem := uint64(2250) * mb
	if !agy.Running {
		t.Fatal("antigravity should be Running=true")
	}
	if agy.ProcessCount != 5 {
		t.Fatalf("antigravity ProcessCount = %d, want 5 (got %+v)", agy.ProcessCount, agy.Processes)
	}
	if agy.MemoryBytes != wantMem {
		t.Fatalf("antigravity MemoryBytes = %d (%d MB), want %d (2250 MB)", agy.MemoryBytes, agy.MemoryBytes/mb, wantMem)
	}
	if agy.MemoryMetric != "phys_footprint" {
		t.Fatalf("MemoryMetric = %q, want phys_footprint", agy.MemoryMetric)
	}
	for _, pr := range agy.Processes {
		if pr.PID == 900 || pr.PID == 901 {
			t.Fatalf("other OS user PID %d leaked into antigravity processes", pr.PID)
		}
	}
	if claude.Running || claude.ProcessCount != 0 || claude.MemoryBytes != 0 {
		t.Fatalf("other OS user claude leaked into current user snapshot: %+v", claude)
	}
}

func TestProgramsLiveClaudeSymlinkVersionDrift(t *testing.T) {
	scanner := NewProgramsLiveScanner(ProgramsLiveEnv{
		IsElevated:    func() bool { return false },
		GOOS:          "darwin",
		HomeDir:       "/Users/alice",
		AppBundleDirs: []string{"/Applications"},
		CurrentUserID: func() string { return "501" },
		ReadDir:       func(string) ([]fs.DirEntry, error) { return nil, os.ErrNotExist },
		ReadFile:      func(string) ([]byte, error) { return nil, os.ErrNotExist },
		Stat:          func(string) (fs.FileInfo, error) { return nil, os.ErrNotExist },
		IsWritable:    func(string) bool { return true },
		LookPath: func(name string) (string, error) {
			if name == "claude" {
				return "/Users/alice/.local/bin/claude", nil
			}
			return "", errors.New("not found")
		},
		EvalSymlinks: func(p string) (string, error) {
			if p == "/Users/alice/.local/bin/claude" {
				return "/Users/alice/.local/share/claude/versions/2.1.358/claude", nil
			}
			return p, nil
		},
		RunCommand: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "/Users/alice/.local/bin/claude" && len(args) == 1 && args[0] == "--version" {
				return []byte("2.1.358 (Claude Code)\n"), nil
			}
			return nil, errors.New("unexpected")
		},
		ListProcesses: func(context.Context) ([]ProcSample, error) {
			return []ProcSample{
				{
					PID:          512,
					ParentPID:    100,
					OwnerID:      "501",
					ExePath:      "/Users/alice/.local/share/claude/versions/2.1.332/claude",
					MemoryBytes:  420 * 1024 * 1024,
					MemoryMetric: "phys_footprint",
				},
			}, nil
		},
	})

	snap := scanner.Scan(context.Background(), nil, true)
	cc := findProgramByID(t, snap, "claude-code")
	if !cc.Installed || !cc.Running {
		t.Fatalf("claude-code should be installed and running: %+v", cc)
	}
	if cc.Version != "2.1.358" {
		t.Fatalf("Version = %q, want 2.1.358", cc.Version)
	}
	if cc.RunningVersion != "2.1.332" {
		t.Fatalf("RunningVersion = %q, want 2.1.332", cc.RunningVersion)
	}
	if cc.RestartToUseVersion != "2.1.358" {
		t.Fatalf("RestartToUseVersion = %q, want 2.1.358", cc.RestartToUseVersion)
	}
	if cc.InstallMethod != "native" {
		t.Fatalf("InstallMethod = %q, want native", cc.InstallMethod)
	}
	foundNote := false
	for _, n := range cc.Notes {
		if n == "Restart to use 2.1.358" {
			foundNote = true
		}
	}
	if !foundNote {
		t.Fatalf("expected note 'Restart to use 2.1.358', got %v", cc.Notes)
	}

	// Verify install method detection helpers.
	if m := detectCLIInstallMethod(`C:\Users\u\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode_x\claude.exe`, ""); m != "winget" {
		t.Fatalf("winget method = %q", m)
	}
	if m := detectCLIInstallMethod("/opt/homebrew/bin/claude", "/opt/homebrew/Caskroom/claude-code/2.1.358/claude"); m != "homebrew" {
		t.Fatalf("homebrew method = %q", m)
	}
	if m := detectCLIInstallMethod("/usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js", ""); m != "npm" {
		t.Fatalf("npm method = %q", m)
	}
}

func TestProgramsLiveCellsAttributionAndUnnamedGuard(t *testing.T) {
	scanner := NewProgramsLiveScanner(ProgramsLiveEnv{
		IsElevated:    func() bool { return false },
		GOOS:          "linux",
		HomeDir:       "/home/alice",
		CurrentUserID: func() string { return "1000" },
		LookPath:      func(string) (string, error) { return "", errors.New("not found") },
		Stat:          func(string) (fs.FileInfo, error) { return nil, os.ErrNotExist },
		ReadFile:      func(string) ([]byte, error) { return nil, os.ErrNotExist },
		ListProcesses: func(context.Context) ([]ProcSample, error) { return nil, nil },
		RunCommand:    func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("not found") },
	})

	cells := []ProgramLiveCell{
		{Name: "build-box", MeshID: "msh_studio", MeshName: "Studio", Harness: "antigravity", State: "running", Busy: true},
		{Name: "docs-bot", MeshID: "msh_studio", MeshName: "Studio", Harness: "antigravity", State: "running", Busy: true},
		{Name: "Design review", MeshID: "msh_studio", MeshName: "Studio", Harness: "claude-code", State: "running", Busy: true},
		{Name: "", MeshID: "msh_studio", MeshName: "Studio", Harness: "cursor", State: "running", Busy: true},
	}

	snap := scanner.Scan(context.Background(), cells, true)
	if !snap.CellsReadable {
		t.Fatal("CellsReadable = false, want true")
	}
	agy := findProgramByID(t, snap, "antigravity")
	if agy.CellsAtWork != 2 || !agy.AllCellsNamed || len(agy.Cells) != 2 {
		t.Fatalf("unexpected antigravity cells: atWork=%d allNamed=%v cells=%+v", agy.CellsAtWork, agy.AllCellsNamed, agy.Cells)
	}
	cc := findProgramByID(t, snap, "claude-code")
	if cc.CellsAtWork != 1 || !cc.AllCellsNamed {
		t.Fatalf("unexpected claude-code cells: atWork=%d allNamed=%v", cc.CellsAtWork, cc.AllCellsNamed)
	}
	cur := findProgramByID(t, snap, "cursor")
	if cur.AllCellsNamed {
		t.Fatal("cursor AllCellsNamed = true despite blank cell name (must fail closed!)")
	}

	// Unreadable cells snapshot fails closed across ALL harnesses (including via UI.GetProgramsLiveStatus).
	t.Setenv(envAppProgramsLive, "1")
	u := &UI{
		snap:                  nil,
		programsLiveScannerFn: func() *ProgramsLiveScanner { return scanner },
	}
	unreadable := u.GetProgramsLiveStatus()
	if unreadable.CellsReadable {
		t.Fatal("CellsReadable = true when UI.snap == nil")
	}
	for _, p := range unreadable.Programs {
		if p.AllCellsNamed {
			t.Errorf("%s AllCellsNamed = true when snapshot unreadable", p.ID)
		}
	}

	// Readable UI.snap wires cells through GetProgramsLiveStatus.
	u.snap = &status.Snapshot{
		Cells: []any{
			map[string]any{
				"name":      "build-box",
				"harness":   "antigravity",
				"mesh_id":   "msh_studio",
				"mesh_name": "Studio",
				"local":     map[string]any{"state": "running"},
			},
		},
	}
	readable := u.GetProgramsLiveStatus()
	if !readable.CellsReadable {
		t.Fatal("CellsReadable = false when UI.snap.Cells is populated")
	}
	agyLive := findProgramByID(t, readable, "antigravity")
	if agyLive.CellsAtWork != 1 || !agyLive.AllCellsNamed {
		t.Fatalf("expected 1 named active cell via UI.snap, got %+v", agyLive)
	}
}

func TestProgramsLiveAll7HarnessesMatrix(t *testing.T) {
	wantOrder := []string{"antigravity", "claude-code", "cursor", "codex", "chatgpt", "opencode", "grok"}

	t.Run("windows", func(t *testing.T) {
		files := map[string]bool{
			`C:\Users\u\AppData\Local\Programs\antigravity\Antigravity.exe`: true,
			`C:\Users\u\AppData\Local\Programs\cursor\Cursor.exe`:           true,
		}
		bins := map[string]string{
			"claude":       `C:\Users\u\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode\claude.exe`,
			"codex":        `C:\Users\u\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex.exe`,
			"opencode":     `C:\Users\u\.local\bin\opencode.exe`,
			"grok":         `C:\Users\u\.local\bin\grok.exe`,
			"agy":          `C:\Users\u\AppData\Local\Programs\antigravity\bin\agy.cmd`,
			"cursor-agent": `C:\Users\u\.local\bin\cursor-agent.exe`,
		}
		scanner := NewProgramsLiveScanner(ProgramsLiveEnv{
			IsElevated:    func() bool { return false },
			GOOS:          "windows",
			HomeDir:       `C:\Users\u`,
			LocalAppData:  `C:\Users\u\AppData\Local`,
			ProgramFiles:  `C:\Program Files`,
			CurrentUserID: func() string { return "S-1-5-21-1" },
			Stat: func(p string) (fs.FileInfo, error) {
				if files[p] {
					return fakeFileInfo{name: filepath.Base(p)}, nil
				}
				return nil, os.ErrNotExist
			},
			ReadFile:   func(string) ([]byte, error) { return nil, os.ErrNotExist },
			IsWritable: func(string) bool { return true },
			LookPath: func(n string) (string, error) {
				if p, ok := bins[n]; ok {
					return p, nil
				}
				return "", errors.New("not found")
			},
			EvalSymlinks: func(p string) (string, error) { return p, nil },
			ReadExeVersion: func(p string) (string, error) {
				if strings.HasSuffix(p, "Antigravity.exe") {
					return "2.43.1", nil
				}
				if strings.HasSuffix(p, "Cursor.exe") {
					return "0.49.1", nil
				}
				return "", nil
			},
			RunCommand: func(_ context.Context, name string, args ...string) ([]byte, error) {
				switch name {
				case bins["claude"]:
					return []byte("2.1.332 (Claude Code)"), nil
				case bins["codex"]:
					return []byte("codex-cli 0.180.0"), nil
				case bins["opencode"]:
					return []byte("2.7.0"), nil
				case bins["grok"]:
					return []byte("grok 1.0.122"), nil
				case bins["agy"]:
					return []byte("1.6.5"), nil
				case bins["cursor-agent"]:
					return []byte("2026.12.23"), nil
				}
				return nil, errors.New("unexpected")
			},
			ReadAppx: func(_ context.Context, pat string) (ProgramMSIXInfo, bool, error) {
				if pat == "*OpenAI*ChatGPT*" {
					return ProgramMSIXInfo{
						Version:           "1.2026.110.0",
						PackageFamilyName: "OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0",
						InstallLocation:   `C:\Program Files\WindowsApps\OpenAI.ChatGPT-Desktop_1.2026.110.0`,
						AppID:             "App",
					}, true, nil
				}
				return ProgramMSIXInfo{}, false, nil
			},
			ListProcesses: func(context.Context) ([]ProcSample, error) { return nil, nil },
		})

		snap := scanner.Scan(context.Background(), nil, true)
		if len(snap.Programs) != 7 {
			t.Fatalf("got %d programs, want 7", len(snap.Programs))
		}
		for i, id := range wantOrder {
			if snap.Programs[i].ID != id {
				t.Errorf("index %d: got %q, want %q", i, snap.Programs[i].ID, id)
			}
			if !snap.Programs[i].Installed || snap.Programs[i].Version == "" {
				t.Errorf("%s not detected cleanly on windows: %+v", id, snap.Programs[i])
			}
			if snap.Programs[i].MemoryMetric != "private" {
				t.Errorf("%s metric = %q, want private", id, snap.Programs[i].MemoryMetric)
			}
		}
		cg := findProgramByID(t, snap, "chatgpt")
		if cg.InstallMethod != "msix" || cg.BundleID != "OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0" {
			t.Fatalf("unexpected Windows ChatGPT MSIX entry: %+v", cg)
		}
	})

	t.Run("darwin_writability_and_bundles", func(t *testing.T) {
		plists := map[string]string{
			"/Applications/Antigravity.app/Contents/Info.plist": `<plist><dict><key>CFBundleIdentifier</key><string>com.google.antigravity</string><key>CFBundleShortVersionString</key><string>2.43.1</string></dict></plist>`,
			"/Applications/Cursor.app/Contents/Info.plist":      `<plist><dict><key>CFBundleIdentifier</key><string>com.todesktop.230313mzl4w4u92</string><key>CFBundleShortVersionString</key><string>3.36.19</string></dict></plist>`,
			"/Applications/ChatGPT.app/Contents/Info.plist":     `<plist><dict><key>CFBundleIdentifier</key><string>com.openai.chat</string><key>CFBundleShortVersionString</key><string>1.2026.110</string></dict></plist>`,
		}
		scanner := NewProgramsLiveScanner(ProgramsLiveEnv{
			IsElevated:    func() bool { return false },
			GOOS:          "darwin",
			HomeDir:       "/Users/standarduser",
			AppBundleDirs: []string{"/Applications"},
			CurrentUserID: func() string { return "502" },
			ReadDir: func(dir string) ([]fs.DirEntry, error) {
				if dir == "/Applications" {
					return []fs.DirEntry{
						fakeDirEntry{name: "Antigravity.app", dir: true},
						fakeDirEntry{name: "Cursor.app", dir: true},
						fakeDirEntry{name: "ChatGPT.app", dir: true},
					}, nil
				}
				return nil, os.ErrNotExist
			},
			ReadFile: func(p string) ([]byte, error) {
				if s, ok := plists[p]; ok {
					return []byte(s), nil
				}
				return nil, os.ErrNotExist
			},
			Stat:          func(string) (fs.FileInfo, error) { return nil, os.ErrNotExist },
			IsWritable:    func(string) bool { return false }, // standard user cannot write /Applications
			LookPath:      func(string) (string, error) { return "", errors.New("not found") },
			ListProcesses: func(context.Context) ([]ProcSample, error) { return nil, nil },
			RunCommand:    func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("none") },
		})
		snap := scanner.Scan(context.Background(), nil, true)
		for _, id := range []string{"antigravity", "cursor", "chatgpt"} {
			p := findProgramByID(t, snap, id)
			if !p.Installed || p.WritableByUser {
				t.Errorf("darwin %s: installed=%v writable=%v", id, p.Installed, p.WritableByUser)
			}
			if len(p.Notes) == 0 || p.Notes[0] != "Admin rights needed" {
				t.Errorf("darwin %s: expected Admin rights needed note, got %v", id, p.Notes)
			}
		}
	})

	t.Run("linux", func(t *testing.T) {
		pkgFiles := map[string]string{
			"/usr/share/antigravity/resources/app/package.json": `{"version":"2.43.1"}`,
			"/usr/share/cursor/resources/app/package.json":      `{"version":"0.49.1"}`,
		}
		existing := map[string]bool{
			"/usr/share/antigravity/antigravity": true,
			"/usr/share/cursor/cursor":           true,
		}
		bins := map[string]string{
			"claude":   "/home/u/.local/bin/claude",
			"codex":    "/usr/local/bin/codex",
			"opencode": "/home/u/.local/bin/opencode",
			"grok":     "/home/u/.local/bin/grok",
			"chatgpt":  "/usr/bin/chatgpt",
		}
		scanner := NewProgramsLiveScanner(ProgramsLiveEnv{
			IsElevated:    func() bool { return false },
			GOOS:          "linux",
			HomeDir:       "/home/u",
			CurrentUserID: func() string { return "1000" },
			Stat: func(p string) (fs.FileInfo, error) {
				if existing[p] {
					return fakeFileInfo{name: filepath.Base(p)}, nil
				}
				return nil, os.ErrNotExist
			},
			ReadFile: func(p string) ([]byte, error) {
				if s, ok := pkgFiles[p]; ok {
					return []byte(s), nil
				}
				return nil, os.ErrNotExist
			},
			IsWritable: func(string) bool { return true },
			LookPath: func(n string) (string, error) {
				if p, ok := bins[n]; ok {
					return p, nil
				}
				return "", errors.New("not found")
			},
			EvalSymlinks:  func(p string) (string, error) { return p, nil },
			ListProcesses: func(context.Context) ([]ProcSample, error) { return nil, nil },
			RunCommand: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "dpkg-query" && len(args) > 0 && args[len(args)-1] == "chatgpt" {
					return []byte("1.2026.110"), nil
				}
				switch name {
				case bins["claude"]:
					return []byte("2.1.358 (Claude Code)"), nil
				case bins["codex"]:
					return []byte("0.180.0"), nil
				case bins["opencode"]:
					return []byte("2.7.0"), nil
				case bins["grok"]:
					return []byte("1.0.122"), nil
				}
				return nil, errors.New("not found")
			},
		})
		snap := scanner.Scan(context.Background(), nil, true)
		for _, id := range wantOrder {
			p := findProgramByID(t, snap, id)
			if !p.Installed || p.Version == "" || p.MemoryMetric != "pss" {
				t.Errorf("linux %s: unexpected entry %+v", id, p)
			}
		}
	})
}

func TestProgramsLiveFrontendBehavior(t *testing.T) {
	jsBytes, err := assetsFS.ReadFile("assets/programs_live.js")
	if err != nil {
		t.Fatalf("missing assets/programs_live.js: %v", err)
	}
	jsSrc := string(jsBytes)
	if strings.Contains(jsSrc, "innerHTML") {
		t.Fatal("assets/programs_live.js must not use innerHTML")
	}
	if regexp.MustCompile(`(?i)coming\s+soon`).MatchString(jsSrc) {
		t.Fatal("assets/programs_live.js must not contain 'coming soon'")
	}

	idxBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(idxBytes), `/programs_live.js`) {
		t.Fatal("assets/index.html missing /programs_live.js script tag")
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}

	// Syntax-check ESM module directly.
	tmpMJS := filepath.Join(t.TempDir(), "programs_live.mjs")
	if err := os.WriteFile(tmpMJS, jsBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(node, "--check", tmpMJS).CombinedOutput(); err != nil {
		t.Fatalf("node --check programs_live.js failed: %v\n%s", err, out)
	}

	// Run behavioral DOM test suite.
	if out, err := exec.Command(node, filepath.Join("testdata", "programs_live_test.js")).CombinedOutput(); err != nil {
		t.Fatalf("testdata/programs_live_test.js failed: %v\n%s", err, out)
	}
}
