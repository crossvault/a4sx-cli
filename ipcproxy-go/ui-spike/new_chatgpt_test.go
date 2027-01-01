package main

import (
	"context"
	"io/fs"
	"strings"
	"testing"
)

// The same on the page of running programs: ChatGPT's own codex.exe isn't a second program there.
func TestNewChatGPTIsOneProgram(t *testing.T) {
	const dir = `C:\Program Files\WindowsApps\OpenAI.Codex_26.1218.14179.0_x64__2p2nqsd0c76g0`
	for _, isNew := range []bool{true, false} {
		sc := placesFS{}.page("windows", "C:/Users/alice")
		sc.env.StoreIsNewChatGPT = func() bool { return isNew }
		sc.env.StoreVersion = func(id string) (string, bool) { return "26.1218.14179.0", id == "codex" }
		sc.env.ReadAppx = func(context.Context, string) (ProgramMSIXInfo, bool, error) {
			return ProgramMSIXInfo{Version: "26.1218.14179.0", InstallLocation: dir, PackageFamilyName: "OpenAI.Codex_2p2nqsd0c76g0"}, isNew, nil
		}
		sc.env.ListProcesses = func(context.Context) ([]ProcSample, error) {
			return []ProcSample{{PID: 10, OwnerID: "1", ExePath: dir + `\app\ChatGPT.exe`, StartTimeUnixNano: 1e18},
				{PID: 11, ParentPID: 10, OwnerID: "1", ExePath: dir + `\app\resources\codex.exe`, StartTimeUnixNano: 2e18}}, nil
		}
		snap := sc.Scan(t.Context(), nil, true)
		cg, cx := findProgramByID(t, snap, "chatgpt"), findProgramByID(t, snap, "codex")
		if !isNew {
			if cx.PartOf != "" || !cx.Installed || !cx.Running {
				t.Errorf("the former Codex app: %+v", cx)
			}
			continue
		}
		if !cg.Installed || cg.Version != "26.1218.14179.0" || !cg.Running || cg.ProcessCount != 2 {
			t.Errorf("ChatGPT: %+v", cg)
		}
		if cx.PartOf != "chatgpt" || !cx.Installed || cx.Running {
			t.Errorf("Codex: %+v", cx)
		}
	}
}

func TestNewChatGPTIsOneProgramOnAMac(t *testing.T) {
	sc := NewProgramsLiveScanner(ProgramsLiveEnv{GOOS: "darwin", HomeDir: "/Users/alice", AppBundleDirs: []string{"/Applications"},
		IsElevated: func() bool { return false }, CurrentUserID: func() string { return "1" },
		LookPath: func(string) (string, error) { return "", fs.ErrNotExist },
		Stat:     func(string) (fs.FileInfo, error) { return nil, fs.ErrNotExist },
		ReadDir: func(string) ([]fs.DirEntry, error) {
			return []fs.DirEntry{fakeDirEntry{name: "ChatGPT.app", dir: true}}, nil
		},
		ReadFile: func(string) ([]byte, error) {
			return []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.openai.codex</string><key>CFBundleName</key><string>ChatGPT</string><key>CFBundleShortVersionString</key><string>26.1218.1</string></dict></plist>`), nil
		},
		IsWritable: func(string) bool { return true },
		ReadAppx:   func(context.Context, string) (ProgramMSIXInfo, bool, error) { return ProgramMSIXInfo{}, false, nil },
		RunCommand: func(context.Context, string, ...string) ([]byte, error) { return nil, fs.ErrNotExist },
		ListProcesses: func(context.Context) ([]ProcSample, error) {
			return []ProcSample{{PID: 10, OwnerID: "1", ExePath: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT", BundlePath: "/Applications/ChatGPT.app", StartTimeUnixNano: 1e18},
				{PID: 11, ParentPID: 10, OwnerID: "1", ExePath: "/Applications/ChatGPT.app/Contents/Resources/codex", BundlePath: "/Applications/ChatGPT.app", StartTimeUnixNano: 2e18}}, nil
		}})
	snap := sc.Scan(t.Context(), nil, true)
	if cg := findProgramByID(t, snap, "chatgpt"); !cg.Installed || cg.Version != "26.1218.1" || !cg.Running || cg.ProcessCount != 2 {
		t.Errorf("ChatGPT: %+v", cg)
	}
	if cx := findProgramByID(t, snap, "codex"); cx.PartOf != "chatgpt" || cx.Running {
		t.Errorf("Codex: %+v", cx)
	}
}

// "Installed programs" shows no second row for it, and no "Not found".
func TestInstalledProgramsShowsNewChatGPTOnce(t *testing.T) {
	src := appJS(t)
	runPage(t, pageFuncs(t, src, "domEl", "detectedChatPrograms", "renderHostSetup")+`
const table = new El("table"), body = new El("tbody"), appPlatform = "windows";
table.id = "harnesses-table"; table.append(body); document.body.append(table);
let snap = null, autostartState = null, watchdogBusy = false, autostartBusy = false, againView = null, hostSetupState = null;
`, `
const rows = (harnesses) => { hostSetupState = { watchdog: {}, harnesses }; renderHostSetup(); return body.children.map((r) => r.textContent); };
let got = rows([{ id: "chatgpt", name: "ChatGPT", installed: true, version: "26.1" }, { id: "codex", name: "Codex", installed: true, version: "26.1", part_of: "chatgpt" }]);
assert.strictEqual(got.length, 1);
assert.match(got[0], /ChatGPT with Codex/);
assert.match(got[0], /26\.1/);
assert.doesNotMatch(got[0], /Not found/);
assert.deepStrictEqual(detectedChatPrograms(), ["ChatGPT"]);
got = rows([{ id: "chatgpt", name: "ChatGPT", installed: false }, { id: "codex", name: "Codex", installed: true, version: "0.181.0" }]);
assert.strictEqual(got.length, 2);
assert.match(got[0], /Not found/);
`)
}

func TestProgramsPageShowsNewChatGPTOnce(t *testing.T) {
	raw, err := assetsFS.ReadFile("assets/programs_live.js")
	if err != nil {
		t.Fatal(err)
	}
	src := strings.ReplaceAll(string(raw), "\r\n", "\n")
	runPage(t, jsPart(t, src, "  function joinParts(", "\n  function renderInstalledRow("), `
const chatgpt = { id: "chatgpt", name: "ChatGPT", installed: true }, codex = { id: "codex", name: "Codex", installed: true, part_of: "chatgpt" };
const names = (...list) => joinParts(list).map((p) => p.title || p.name);
assert.deepStrictEqual(names(codex, chatgpt), ["ChatGPT with Codex"]);
assert.deepStrictEqual(joinParts([codex, chatgpt])[0].parts, ["codex"], "its buttons are kept");
assert.deepStrictEqual(names({ ...codex, cells: [{ name: "a" }] }, chatgpt), ["Codex", "ChatGPT"], "its cells stay visible");
assert.deepStrictEqual(names({ ...codex, part_of: "" }, chatgpt), ["Codex", "ChatGPT"]);
`)
}
