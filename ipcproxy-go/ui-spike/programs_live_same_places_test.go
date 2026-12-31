package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// placesFS is a computer on which only the given files exist. Paths of all systems, without regard to case.
type placesFS struct {
	files fstest.MapFS
	path  map[string]string // command: where PATH finds it
}

func placeKey(p string) string {
	p = strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	return strings.TrimPrefix(path.Clean(strings.TrimPrefix(p, "c:")), "/")
}
func (f placesFS) stat(p string) (fs.FileInfo, error)      { return fs.Stat(f.files, placeKey(p)) }
func (f placesFS) read(p string) ([]byte, error)           { return fs.ReadFile(f.files, placeKey(p)) }
func (f placesFS) readDir(p string) ([]fs.DirEntry, error) { return fs.ReadDir(f.files, placeKey(p)) }
func (f placesFS) look(n string) (string, error) {
	if p := f.path[n]; p != "" {
		return p, nil
	}
	return "", errors.New("not in PATH")
}

func (f placesFS) older(goos, home string, asked func(kind, what string)) *status.HarnessDetector {
	d := status.NewHarnessDetector()
	d.GOOS, d.HomeDir, d.A4SXDir = goos, home, ""
	d.Getenv = func(k string) string {
		switch {
		case goos == "windows" && k == "LOCALAPPDATA":
			return home + "/AppData/Local"
		case goos == "windows" && k == "APPDATA":
			return home + "/AppData/Roaming"
		}
		return ""
	}
	d.LookPath = func(n string) (string, error) { asked("command", n); return f.look(n) }
	d.Stat = func(p string) (os.FileInfo, error) { asked("file", p); return f.stat(p) }
	d.ReadDir, d.ReadFile = f.readDir, f.read
	d.EvalSymlinks = func(p string) (string, error) { return p, nil }
	d.RunVersionFn = func(context.Context, string, ...string) (string, error) { return "2.7.0", nil }
	d.IsElevated = func() bool { return false }
	d.ReadPEFileVersion = func(string) string { return "" }
	d.StorePackages = func() ([]string, error) { return nil, nil }
	return d
}

func (f placesFS) page(goos, home string) *ProgramsLiveScanner {
	env := ProgramsLiveEnv{GOOS: goos, HomeDir: home, CurrentUserID: func() string { return "1" }, IsElevated: func() bool { return false },
		ListProcesses: func(context.Context) ([]ProcSample, error) { return nil, nil },
		LookPath:      f.look, EvalSymlinks: func(p string) (string, error) { return p, nil }, Stat: f.stat, ReadFile: f.read, ReadDir: f.readDir,
		IsWritable:     func(string) bool { return true },
		ReadExeVersion: func(string) (string, error) { return "", nil },
		RunCommand: func(_ context.Context, name string, _ ...string) ([]byte, error) {
			if _, system := programsSystemTools[name]; system {
				return nil, errors.New("not there")
			}
			return []byte("2.7.0"), nil
		},
		ReadAppx:     func(context.Context, string) (ProgramMSIXInfo, bool, error) { return ProgramMSIXInfo{}, false, nil },
		StoreVersion: func(string) (string, bool) { return "", false },
	}
	if goos == "windows" {
		env.LocalAppData, env.AppData, env.ProgramFiles = home+"/AppData/Local", home+"/AppData/Roaming", "C:/Program Files"
	}
	return NewProgramsLiveScanner(env)
}

// The page and the older list (Get started, Diagnose) must not disagree about whether a program is there. Every place the
// older one looks in is tried with nothing else on the computer.
func TestProgramsPageFindsWhatTheOlderListFinds(t *testing.T) {
	ids := map[string]string{"antigravity.app": bundleIDAntigravity, "cursor.app": bundleIDCursor, "chatgpt.app": bundleIDChatGPT, "grok.app": "com.example.grok"}
	for goos, home := range map[string]string{"windows": "C:/Users/alice", "darwin": "/Users/alice", "linux": "/home/alice"} {
		var mu sync.Mutex
		places := map[string]bool{}
		empty := placesFS{files: fstest.MapFS{}}
		empty.older(goos, home, func(kind, what string) {
			mu.Lock()
			defer mu.Unlock()
			places[kind+" "+filepath.ToSlash(what)] = true
		}).Get(t.Context(), true)
		var list []string
		for p := range places {
			list = append(list, p)
		}
		sort.Strings(list)
		found := 0
		for _, place := range list {
			kind, what, _ := strings.Cut(place, " ")
			f := placesFS{files: fstest.MapFS{}, path: map[string]string{}}
			switch {
			case kind == "command":
				at := "/tools/" + what
				if goos == "windows" {
					at = "C:/tools/" + what + ".cmd"
				}
				f.path[what] = at
				f.files[placeKey(at)] = &fstest.MapFile{Data: []byte("x")}
			case strings.HasSuffix(what, ".app"):
				id := ids[strings.ToLower(path.Base(what))]
				f.files[placeKey(what)+"/contents/info.plist"] = &fstest.MapFile{Data: []byte("<plist><dict><key>CFBundleIdentifier</key><string>" + id +
					"</string><key>CFBundleShortVersionString</key><string>2.7.0</string></dict></plist>")}
			default:
				f.files[placeKey(what)] = &fstest.MapFile{Data: []byte("x")}
			}
			page := map[string]ProgramLiveEntry{}
			for _, p := range f.page(goos, home).Scan(t.Context(), nil, true).Programs {
				page[p.ID] = p
			}
			for _, h := range f.older(goos, home, func(string, string) {}).Get(t.Context(), true) {
				if p, both := page[h.ID]; both && h.Installed {
					found++
					if !p.Installed {
						t.Errorf("%s, only %s: the older list finds %s, the page says it isn't installed", goos, place, h.ID)
					}
				}
			}
		}
		if found < 15 {
			t.Errorf("%s: only %d places tried, the test no longer sees where the older list looks", goos, found)
		}
	}
}

// Cursor installed elsewhere, its command in PATH: the page shows the app itself, not only the command.
func TestProgramsPageFindsTheAppBehindItsCommand(t *testing.T) {
	f := placesFS{files: fstest.MapFS{}, path: map[string]string{"cursor": `C:\Tools\Cursor\resources\app\bin\cursor.cmd`}}
	for _, p := range []string{`C:\Tools\Cursor\resources\app\bin\cursor.cmd`, `C:\Tools\Cursor\Cursor.exe`} {
		f.files[placeKey(p)] = &fstest.MapFile{Data: []byte("x")}
	}
	p := findProgramByID(t, f.page("windows", "C:/Users/alice").Scan(t.Context(), nil, true), "cursor")
	if !p.Installed || !strings.HasSuffix(strings.ReplaceAll(p.BinaryPath, `\`, "/"), "/Tools/Cursor/Cursor.exe") {
		t.Fatalf("Cursor behind its command: installed=%v, %s", p.Installed, p.BinaryPath)
	}
}

// A network drive that's gone holds a file call for minutes, and no limit reaches into it. The page answers all the same,
// says so for what it couldn't check, and starts nothing twice while it hangs.
func TestProgramsPageAnswersWhileAFolderHangs(t *testing.T) {
	gone := make(chan struct{})
	var mu sync.Mutex
	started := 0
	f := placesFS{files: fstest.MapFS{placeKey("/home/alice/.local/bin/claude"): &fstest.MapFile{Data: []byte("x")}}}
	sc := f.page("linux", "/home/alice")
	sc.env.LookPath = func(n string) (string, error) {
		if n == "codex" {
			mu.Lock()
			started++
			mu.Unlock()
			<-gone
		}
		return f.look(n)
	}
	for i, limit := range []time.Duration{programsProgramTimeout + 4*time.Second, 2 * time.Second} {
		t0 := time.Now()
		snap := sc.Scan(t.Context(), nil, true)
		if d := time.Since(t0); d > limit {
			t.Errorf("look %d: answered after %s, want under %s", i+1, d, limit)
		}
		if p := findProgramByID(t, snap, "codex"); p.Installed || !p.CheckFailed || p.Name != "Codex" || p.Kind != "cli" {
			t.Errorf("look %d: the program that hangs must be \"Couldn't check\": %+v", i+1, p)
		}
		if p := findProgramByID(t, snap, "claude-code"); !p.Installed {
			t.Errorf("look %d: the others are still found", i+1)
		}
	}
	mu.Lock()
	if started != 1 {
		t.Errorf("the look that hangs was started %d times, want once", started)
	}
	mu.Unlock()
	close(gone)
	for t0 := time.Now(); sc.stuck.has("codex"); time.Sleep(10 * time.Millisecond) {
		if time.Since(t0) > 5*time.Second {
			t.Fatal("the look came back, but it still counts as hanging")
		}
	}
	if p := findProgramByID(t, sc.Scan(t.Context(), nil, true), "codex"); p.CheckFailed {
		t.Error("the folder is back: the program can be checked again")
	}
}
