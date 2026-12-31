package main

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// lookEnv is a Mac on which only the files in have exist and nothing is in PATH, as for an app started from the Finder.
func lookEnv(t *testing.T, procs []ProcSample, have ...string) ProgramsLiveEnv {
	t.Helper()
	self, err := os.Stat("programs_live.go")
	if err != nil {
		t.Fatal(err)
	}
	return ProgramsLiveEnv{
		GOOS: "darwin", HomeDir: "/Users/alice", AppBundleDirs: []string{"/Applications"},
		CurrentUserID: func() string { return "501" },
		IsElevated:    func() bool { return false },
		ListProcesses: func(context.Context) ([]ProcSample, error) { return procs, nil },
		LookPath:      func(string) (string, error) { return "", errors.New("not in PATH") },
		EvalSymlinks:  func(p string) (string, error) { return p, nil },
		Stat: func(p string) (fs.FileInfo, error) {
			for _, h := range have {
				if h == p {
					return self, nil
				}
			}
			return nil, fs.ErrNotExist
		},
		ReadFile:   func(string) ([]byte, error) { return nil, fs.ErrNotExist },
		ReadDir:    func(string) ([]fs.DirEntry, error) { return nil, fs.ErrNotExist },
		IsWritable: func(string) bool { return true },
		RunCommand: func(context.Context, string, ...string) ([]byte, error) { return []byte("tool v2.7.0\n"), nil },
	}
}

func TestProgramsLiveFindsProgramsOutsideAShortPath(t *testing.T) {
	snap := NewProgramsLiveScanner(lookEnv(t, nil, "/Users/alice/.local/bin/codex", "/opt/homebrew/bin/grok",
		"/Users/alice/.opencode/bin/opencode", "/usr/local/bin/claude", "/opt/homebrew/bin/cursor-agent")).Scan(t.Context(), nil, true)
	for _, id := range []string{"codex", "grok", "opencode", "claude-code"} {
		p := findProgramByID(t, snap, id)
		if !p.Installed || p.Version != "2.7.0" {
			t.Errorf("%s: installed=%v version=%q, want installed, 2.7.0 (printed as v2.7.0)", id, p.Installed, p.Version)
		}
	}
	if c := findProgramByID(t, snap, "cursor").CompanionCLI; c == nil || c.BinaryPath != "/opt/homebrew/bin/cursor-agent" {
		t.Errorf("cursor-agent in the Homebrew folder wasn't found: %+v", c)
	}
}

func TestProgramsLiveElevatedStartsNothing(t *testing.T) {
	env := lookEnv(t, nil, "/Users/alice/.local/bin/codex", "/opt/homebrew/bin/opencode")
	env.IsElevated = func() bool { return true }
	env.RunCommand = func(_ context.Context, name string, _ ...string) ([]byte, error) {
		t.Errorf("started %q with administrator rights", name)
		return nil, errors.New("no")
	}
	if p := findProgramByID(t, NewProgramsLiveScanner(env).Scan(t.Context(), nil, true), "codex"); !p.Installed || p.Version != "" {
		t.Errorf("codex: %+v, want installed without a version", p)
	}
}

func TestProgramsLiveClaudeDesktopIsNotClaudeCode(t *testing.T) {
	procs := []ProcSample{
		{PID: 10, OwnerID: "501", ExePath: "/Applications/Claude.app/Contents/MacOS/Claude", CommandLine: "Claude", MemoryBytes: 600},
		{PID: 11, OwnerID: "501", ExePath: "/Users/alice/.local/share/claude/versions/2.3.4", CommandLine: "claude", MemoryBytes: 100},
	}
	p := findProgramByID(t, NewProgramsLiveScanner(lookEnv(t, procs)).Scan(t.Context(), nil, true), "claude-code")
	if p.MemoryBytes != 100 || p.ProcessCount != 1 {
		t.Errorf("memory %d in %d processes, want 100 in 1", p.MemoryBytes, p.ProcessCount)
	}
	if p := findProgramByID(t, NewProgramsLiveScanner(lookEnv(t, procs[:1])).Scan(t.Context(), nil, true), "claude-code"); p.Running || p.Installed {
		t.Errorf("only the desktop app is open, but: %+v", p)
	}
	for _, exe := range []string{`C:\Users\a\AppData\Local\AnthropicClaude\app-1.2.3\claude.exe`, `C:\Program Files\WindowsApps\Claude_1.2.3.0_x64__pzs8sxrjxfjjc\app\Claude.exe`} {
		if !isClaudeDesktopProc(ProcSample{ExePath: exe}) {
			t.Errorf("%s isn't seen as the desktop app", exe)
		}
	}
	for _, exe := range []string{`C:\Users\a\.local\bin\claude.exe`,
		"/Users/a/Library/Application Support/Claude/claude-code-fixed/a/claude.app/Contents/MacOS/claude"} {
		if isClaudeDesktopProc(ProcSample{ExePath: exe}) {
			t.Errorf("%s is Claude Code, but it is seen as the desktop app", exe)
		}
	}
}

func TestProgramsLiveItsOwnQuestionIsNoRunningProgram(t *testing.T) {
	now := time.Now()
	procs := []ProcSample{
		{PID: 20, ParentPID: 7, OwnerID: "501", ExePath: "/opt/homebrew/bin/opencode", CommandLine: "/opt/homebrew/bin/opencode --version"},
		{PID: 21, ParentPID: 7, ExePath: "codex.exe", StartTimeUnixNano: now.Add(-time.Second).UnixNano()},
		{PID: 22, ParentPID: 7, ExePath: "codex.exe", StartTimeUnixNano: now.Add(-time.Hour).UnixNano()},
		{PID: 23, ParentPID: 8, ExePath: "codex.exe", StartTimeUnixNano: now.UnixNano()},
	}
	if got := dropOwnVersionQuestions(procs, 7, now); len(got) != 2 || got[0].PID != 22 || got[1].PID != 23 {
		t.Errorf("left: %+v, want 22 and 23", got)
	}
	if p := findProgramByID(t, NewProgramsLiveScanner(lookEnv(t, procs[:1])).Scan(t.Context(), nil, true), "opencode"); p.Running {
		t.Error("the version question counts as a running OpenCode")
	}
}

func TestProgramsLiveOneSlowProgramDoesntSpoilTheOthers(t *testing.T) {
	env := lookEnv(t, nil, "/Users/alice/.local/bin/codex", "/Users/alice/.local/bin/grok")
	env.GOOS = "windows"
	env.LocalAppData, env.AppData, env.ProgramFiles = `C:\L`, `C:\A`, `C:\P`
	env.LookPath = func(n string) (string, error) {
		if n == "codex" || n == "grok" {
			return `C:\x\` + n + ".exe", nil
		}
		return "", errors.New("not in PATH")
	}
	env.StoreVersion = func(string) (string, bool) { return "", false }
	env.ReadAppx = func(ctx context.Context, _ string) (ProgramMSIXInfo, bool, error) {
		<-ctx.Done()
		return ProgramMSIXInfo{}, false, ctx.Err()
	}
	env.RunCommand = func(ctx context.Context, name string, _ ...string) ([]byte, error) {
		if strings.Contains(name, "codex") {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return []byte("1.2.3"), nil
	}
	env.ListProcesses = func(context.Context) ([]ProcSample, error) { return nil, errors.New("no list") }
	begin := time.Now()
	snap := NewProgramsLiveScanner(env).Scan(t.Context(), nil, true)
	if d := time.Since(begin); d > programsProgramTimeout+3*time.Second {
		t.Errorf("the scan took %v", d)
	}
	if snap.RunningKnown {
		t.Error("the process list couldn't be read, but the page counts what is running")
	}
	if p := findProgramByID(t, snap, "chatgpt"); p.Installed || !p.CheckFailed {
		t.Errorf("chatgpt: %+v, want couldn't check", p)
	}
	if p := findProgramByID(t, snap, "codex"); !p.Installed || p.CheckFailed {
		t.Errorf("codex: %+v, want installed", p)
	}
	if p := findProgramByID(t, snap, "grok"); p.Version != "1.2.3" {
		t.Errorf("grok: %+v, want 1.2.3", p)
	}
	if p := findProgramByID(t, snap, "opencode"); p.Installed || p.CheckFailed {
		t.Errorf("opencode: %+v, want not installed", p)
	}
}

func TestProgramsLiveKeepsCommandLinesOutOfThePage(t *testing.T) {
	b, err := json.Marshal(ProgramLiveProcess{PID: 1, CommandLine: "claude -p private-words"})
	if err != nil || strings.Contains(string(b), "private-words") {
		t.Errorf("page data: %s %v", b, err)
	}
}

func TestProgramsLiveVersionNumbers(t *testing.T) {
	for in, want := range map[string]string{"opencode v2.7.0": "2.7.0", "2.3.4 (Claude Code)": "2.3.4", "v1.2": "1.2", "codex-cli 0.180.0": "0.180.0",
		"Antigravity-2.44.0.exe": "2.44.0", "grok 1.0.122 (abc)": "1.0.122", "no number": ""} {
		if got := parseSemverLike(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// The scan starts programs, so it belongs to an opened page, not to each start of the app.
func TestProgramsLiveLooksOnlyWhenThePageIsOpened(t *testing.T) {
	js, err := assetsFS.ReadFile("assets/programs_live.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), "if (pageShown()) await refreshProgramsLive();") {
		t.Error("the page scans at the start of the app")
	}
	if part := jsPart(t, appJS(t), "function selectSettingsSection(", "\n}\n"); !strings.Contains(part, "__a4sxProgramsLive.pageOpened()") {
		t.Error("opening the page doesn't look again")
	}
}

// A real program that hangs ends at the limit, with whatever it started.
func TestProgramsLiveHangingProgramEndsAtTheLimit(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("a .cmd file")
	}
	if _, err := exec.LookPath("ping"); err != nil {
		t.Skip(err)
	}
	bin := filepath.Join(t.TempDir(), "slow.cmd")
	if err := os.WriteFile(bin, []byte("@ping -n 9 127.0.0.1\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	begin := time.Now()
	if _, err := defaultRunCommandReadOnly(t.Context(), bin, "--version"); err == nil {
		t.Error("no error")
	}
	if d := time.Since(begin); d > programsCommandTimeout+2*time.Second {
		t.Errorf("held the page for %v", d)
	}
}
