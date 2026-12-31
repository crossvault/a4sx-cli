package launch

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

type madeUpProc struct {
	parent int
	name   string
	start  uint64
}

func madeUpTable(all map[int]madeUpProc) procTable {
	return procTable{func(pid int) (int, string) { return all[pid].parent, all[pid].name }, func(pid int) uint64 { return all[pid].start }}
}

func sidOf(pid int) string { return "aaaaaaaa-0000-0000-0000-" + strconv.Itoa(100000000000+pid) }

func writeSession(t *testing.T, overlay string, pid int, at time.Time) {
	t.Helper()
	dir := filepath.Join(overlay, "sessions")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"sessionId": sidOf(pid), "pid": pid, "cwd": overlay})
	file := filepath.Join(dir, strconv.Itoa(pid)+".json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(file, at, at); err != nil {
		t.Fatal(err)
	}
}

// 100 is what a4sx started. Only a process that it began by way of shells is the chat.
func TestTheChatBelowAShell(t *testing.T) {
	const root = 100
	npm := map[int]madeUpProc{root: {1, "cmd.exe", 10}, 1: {0, "a4sx.exe", 5}, 200: {root, "node.exe", 20}}
	with := func(more map[int]madeUpProc) map[int]madeUpProc {
		all := maps.Clone(npm)
		maps.Copy(all, more)
		return all
	}
	for name, c := range map[string]struct {
		all   map[int]madeUpProc
		files []int
		old   []int // files from before this start
		want  int
	}{
		"claude.exe itself":                         {map[int]madeUpProc{root: {1, "claude.exe", 10}}, []int{root}, nil, root},
		"claude.exe, and another one inside":        {map[int]madeUpProc{root: {1, "claude.exe", 10}, 300: {root, "cmd.exe", 30}, 301: {300, "claude.exe", 31}}, []int{root, 301}, nil, root},
		"claude.exe that says nothing":              {map[int]madeUpProc{root: {1, "claude.exe", 10}, 300: {root, "cmd.exe", 30}, 301: {300, "claude.exe", 31}}, []int{301}, nil, 0},
		"claude.cmd":                                {npm, []int{200}, nil, 200},
		"claude.cmd in capitals":                    {with(map[int]madeUpProc{root: {1, "CMD.EXE", 10}}), []int{200}, nil, 200},
		"cli-wrapper.cjs":                           {map[int]madeUpProc{root: {1, "node", 10}, 200: {root, "claude", 20}}, []int{200}, nil, 200},
		"cli-wrapper.cjs behind claude.cmd":         {with(map[int]madeUpProc{201: {200, "claude.exe", 21}}), []int{201}, nil, 201},
		"a script without exec":                     {map[int]madeUpProc{root: {1, "dash", 10}, 200: {root, "claude", 10}}, []int{200}, nil, 200},
		"inside a chat that is Node.js":             {map[int]madeUpProc{root: {1, "node", 10}, 300: {root, "zsh", 30}, 301: {300, "claude", 31}}, []int{301}, nil, 0},
		"an agent of the chat":                      {with(map[int]madeUpProc{200: {root, "claude.exe", 20}, 201: {200, "claude.exe", 21}}), []int{200, 201}, nil, 200},
		"claude.ps1 behind it":                      {with(map[int]madeUpProc{200: {root, "powershell.exe", 20}, 201: {200, "node.exe", 21}}), []int{201}, nil, 201},
		"an old file with the shell's number":       {npm, []int{200}, []int{root}, 200},
		"only an old file":                          {npm, nil, []int{200}, 0},
		"nothing written yet":                       {npm, nil, nil, 0},
		"another one started inside the chat":       {with(map[int]madeUpProc{300: {200, "cmd.exe", 30}, 301: {300, "claude.exe", 31}}), []int{200, 301}, nil, 200},
		"only the one started inside the chat":      {with(map[int]madeUpProc{300: {200, "cmd.exe", 30}, 301: {300, "claude.exe", 31}}), []int{301}, nil, 0},
		"somebody else's":                           {with(map[int]madeUpProc{400: {1, "cmd.exe", 11}, 401: {400, "claude.exe", 40}}), []int{401}, nil, 0},
		"somebody else's too":                       {with(map[int]madeUpProc{400: {1, "cmd.exe", 11}, 401: {400, "claude.exe", 40}}), []int{200, 401}, nil, 200},
		"two of the same start":                     {with(map[int]madeUpProc{201: {root, "claude.exe", 21}}), []int{200, 201}, nil, 0},
		"the shell in between has ended":            {with(map[int]madeUpProc{201: {150, "claude.exe", 21}}), []int{201}, nil, 0},
		"its number belongs to a younger one":       {with(map[int]madeUpProc{150: {root, "cmd.exe", 50}, 201: {150, "claude.exe", 21}}), []int{201}, nil, 0},
		"the chat has ended, the number isn't used": {map[int]madeUpProc{root: {1, "cmd.exe", 10}}, []int{200}, nil, 0},
		"when the shell between began isn't known":  {with(map[int]madeUpProc{150: {root, "cmd.exe", 0}, 201: {150, "claude.exe", 21}}), []int{201}, nil, 0},
		"an old file of one that runs still":        {with(map[int]madeUpProc{201: {root, "claude.exe", 21}}), []int{200}, []int{201}, 200},
		"a ring of numbers":                         {with(map[int]madeUpProc{201: {202, "cmd.exe", 21}, 202: {201, "cmd.exe", 21}}), []int{201}, nil, 0},
	} {
		t.Run(name, func(t *testing.T) {
			overlay := t.TempDir()
			w := NewSessionWatch(overlay, time.Now())
			w.procs = madeUpTable(c.all)
			w.SetHarnessPID(root)
			for _, pid := range c.files {
				writeSession(t, overlay, pid, time.Now())
			}
			for _, pid := range c.old {
				writeSession(t, overlay, pid, time.Now().Add(-time.Hour))
			}
			w.Poll()
			want := ""
			if c.want != 0 {
				want = sidOf(c.want)
			}
			if w.sid != want || w.Known() != (want != "") {
				t.Fatalf("%q, not %q", w.sid, want)
			}
		})
	}
	t.Run("the number of the shell was used again", func(t *testing.T) {
		overlay, all := t.TempDir(), maps.Clone(npm)
		w := NewSessionWatch(overlay, time.Now())
		w.procs = madeUpTable(all)
		w.SetHarnessPID(root)
		all[root], all[200] = madeUpProc{7, "cmd.exe", 60}, madeUpProc{root, "claude.exe", 61}
		writeSession(t, overlay, 200, time.Now())
		if w.Poll(); w.Known() {
			t.Error("found below another shell")
		}
	})
}

// What was found stays when the shell above it ends. A second one of the same start, or one that ended, is no guess.
func TestTheChatWhileItRuns(t *testing.T) {
	overlay := t.TempDir()
	all := map[int]madeUpProc{100: {1, "cmd.exe", 10}, 150: {100, "cmd.exe", 15}, 200: {150, "claude.exe", 20}}
	w := NewSessionWatch(overlay, time.Now())
	w.procs = madeUpTable(all)
	w.SetHarnessPID(100)
	look := func() { w.chatLook = time.Time{}; w.Poll() }
	writeSession(t, overlay, 200, time.Now())
	look()
	delete(all, 150)
	writeSession(t, overlay, 900, time.Now()) // somebody else's: the processes are looked at again
	look()
	if w.sid != sidOf(200) {
		t.Fatalf("the shell in between ended: %q", w.sid)
	}
	delete(all, 200)
	if look(); !w.Known() {
		t.Error("the shell ends right after the chat, and it's forgotten")
	}
	if look(); w.Known() {
		t.Error("the shell goes on without the chat, and nobody knows what comes")
	}
	all[210] = madeUpProc{100, "claude.exe", 30}
	writeSession(t, overlay, 210, time.Now())
	if look(); w.sid != sidOf(210) {
		t.Errorf("started anew by its shell: %q", w.sid)
	}
	all[211] = madeUpProc{100, "claude.exe", 31}
	writeSession(t, overlay, 211, time.Now())
	look()
	delete(all, 211)
	const other = "33333333-0000-0000-0000-000000000003"
	proj := filepath.Join(overlay, "projects", "p")
	doc, _ := json.Marshal(map[string]any{"projects": map[string]any{overlay: map[string]any{"lastSessionId": other}}})
	if err := errors.Join(os.MkdirAll(proj, 0o700), os.WriteFile(filepath.Join(proj, other+".jsonl"), nil, 0o600), os.WriteFile(filepath.Join(overlay, ".claude.json"), doc, 0o600)); err != nil {
		t.Fatal(err)
	}
	if look(); w.Known() || w.ResolveSID(overlay) != "" {
		t.Error("two of the same start, and one was taken")
	}
}

func TestTheConversationIsNotKnown(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	noManaged(t)
	resetCellsStore(t)
	const cell, iid = "chatcell", "ins_chat0001"
	bin, cwd := buildFakeHelper(t), resolvedFolder(t.TempDir())
	writeStoredCellFixture(t, "msh_chat1", cell, iid, "127.0.0.1:19999", "a4sx_cellkey_chat_1234567890")
	start := func() (chat string, argv []string, errs string) { // it ends at once, and nobody types anything
		t.Helper()
		report := filepath.Join(t.TempDir(), "r.json")
		var out, errb bytes.Buffer
		if rc := RunWithDeps(lastArgs(cell), cli.Streams{Out: &out, Err: &errb}, Deps{ClaudeBin: bin, SkipProxy: true, Cwd: cwd,
			Env: append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+report)}); rc != 0 {
			t.Fatal(rc, errb.String())
		}
		var rep struct{ Argv []string }
		raw, _ := os.ReadFile(report)
		_ = json.Unmarshal(raw, &rep)
		return LastStart(cell, iid).Chat, rep.Argv, errb.String()
	}
	if chat, argv, errs := start(); chat != "" || len(argv) == 0 || resumes(argv) || strings.Contains(errs, TextLastChatUnknown) {
		t.Fatalf("nothing was lost: %q %q %s", chat, argv, errs)
	}

	r := *LastStart(cell, iid)
	lost := r
	lost.Chat = ChatUnknown
	if lost.Key() != r.Key() || r.Differs(lost) != nil || !lost.Repeatable() {
		t.Error("another way of starting?")
	}
	if err := saveLastStart(cell, iid, lost); err != nil {
		t.Fatal(err)
	}
	for range 2 { // it's said, and as nobody typed anything, it stays
		if chat, argv, errs := start(); chat != ChatUnknown || resumes(argv) || !strings.Contains(errs, TextLastChatUnknown) {
			t.Fatalf("%q %q %s", chat, argv, errs)
		}
	}
	// with an earlier conversation that one goes on, and it's said too
	proj := filepath.Join(UserClaudeDir(), "projects", "chat")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(proj) })
	file, old := filepath.Join(proj, thereSID+".jsonl"), time.Now().Add(-time.Hour)
	if err := errors.Join(os.WriteFile(file, []byte("{}\n"), 0o600), os.Chtimes(file, old, old), SaveLastSession(cell, iid, thereSID, cwd)); err != nil {
		t.Fatal(err)
	}
	if chat, argv, errs := start(); chat != ChatUnknown || !resumes(argv) || !strings.Contains(errs, "resuming") || !strings.Contains(errs, TextLastChatUnknown) {
		t.Errorf("%q %q %s", chat, argv, errs)
	}

	// somebody typed somewhere meanwhile, and Claude Code never said where it was
	soon := time.Now().Add(time.Hour)
	if err := errors.Join(saveLastStart(cell, iid, r), os.Chtimes(file, soon, soon)); err != nil {
		t.Fatal(err)
	}
	if chat, _, _ := start(); chat != ChatUnknown {
		t.Errorf("it may be another one now: %q", chat)
	}

	lost.Chat = "x"
	if raw, _ := json.Marshal(lost); StartOf(string(raw)) != nil {
		t.Error("a record that launch doesn't write")
	}
}

func TestStartNumber(t *testing.T) {
	early, late := startNumber(pf.FormatMacLstart(1_800_000_001)), startNumber(pf.FormatMacLstart(1_800_000_002))
	if early != 1_800_000_001 || late != early+1 || startNumber("133700000000000000") != 133700000000000000 || startNumber("") != 0 || startNumber("x") != 0 {
		t.Error(early, late)
	}
	if me := os.Getpid(); procStart(me) == 0 || !systemProcsKnow(me) {
		t.Error("this process isn't found")
	}
}

func systemProcsKnow(pid int) bool {
	parent, name := systemProcs.parent(pid)
	return parent == os.Getppid() && name != ""
}

func TestUntouched(t *testing.T) {
	overlay, now := t.TempDir(), time.Now()
	w := NewSessionWatch(overlay, now)
	proj := filepath.Join(overlay, "projects", "p")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	put := func(name string, at time.Time) {
		t.Helper()
		file := filepath.Join(proj, name)
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(file, at, at); err != nil {
			t.Fatal(err)
		}
	}
	if !w.Untouched() {
		t.Error("no conversation at all")
	}
	put("old.jsonl", now.Add(-time.Hour))
	put("new.txt", now)
	if !w.Untouched() {
		t.Error("only older ones")
	}
	if put("new.jsonl", now); w.Untouched() {
		t.Error("somebody typed")
	}
}

// With real processes: a hard stop leaves what stands in the files while Claude Code runs.
func TestTheChatIsKnownWhileItRunsBehindAScript(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	noManaged(t)
	bin := buildFakeHelper(t)
	const sid = "77777777-2222-3333-4444-666666666666"
	type start struct {
		script string
		quiet  bool // the stand-in writes no session file
		gone   bool // the script ends, and the stand-in goes on
	}
	starts, file := map[string]start{
		"exe":        {},
		"script":     {script: "#!/bin/sh\n\"" + bin + "\" \"$@\"\nexit $?\n"},
		"notwritten": {script: "#!/bin/sh\n\"" + bin + "\" \"$@\"\nexit $?\n", quiet: true},
	}, "claude"
	if cli.Win() {
		starts, file = map[string]start{
			"exe":        {},
			"cmd":        {script: "@\"" + bin + "\" %*\r\n"},
			"ps1":        {script: "@powershell -NoProfile -ExecutionPolicy Bypass -Command \"& '" + bin + "'\"\r\n"},
			"cmdinside":  {script: "@cmd /d /c \"" + bin + "\"\r\n"},
			"goneon":     {script: "@start \"\" /b \"" + bin + "\"\r\n", quiet: true, gone: true},
			"notwritten": {script: "@\"" + bin + "\" %*\r\n", quiet: true},
		}, "claude.cmd"
	}
	for name, c := range starts {
		t.Run(name, func(t *testing.T) {
			resetCellsStore(t)
			claude, cwd, cell, iid := bin, t.TempDir(), "npm"+name, "ins_npm00001"
			if c.script != "" {
				claude = filepath.Join(t.TempDir(), file)
				if err := os.WriteFile(claude, []byte(c.script), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			writeStoredCellFixture(t, "msh_npm1", cell, iid, "127.0.0.1:19999", "a4sx_cellkey_npm_1234567890")
			env := append(os.Environ(), "FAKE_MODE=harness", "FAKE_CWD="+cwd, "FAKE_SLEEP_MS="+map[bool]string{false: "20000", true: "3000"}[c.gone])
			if !c.quiet {
				env = append(env, "FAKE_WRITE_SID="+sid)
			}
			stop, done := make(chan struct{}), make(chan int, 1)
			var out, errb bytes.Buffer
			go func() {
				done <- RunWithDeps(lastArgs(cell), cli.Streams{Out: &out, Err: &errb}, Deps{ClaudeBin: claude, SkipProxy: true, Cwd: cwd, StopCh: stop, Env: env})
			}()
			var last *LastSessionRecord
			var start *StartRecord
			if c.gone {
				if rc := <-done; rc != 0 || LastStart(cell, iid) == nil || LastStart(cell, iid).Chat != ChatUnknown {
					t.Fatalf("the script ended before Claude Code: %d %+v", rc, LastStart(cell, iid))
				}
				return
			}
			wait := 15 * time.Second
			if c.quiet {
				wait = 4 * time.Second
			}
			for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
				last, start = LoadLastSession(cell, iid), LastStart(cell, iid)
				if last != nil && start != nil && start.Chat == "" {
					break
				}
			}
			close(stop)
			<-done
			if c.quiet {
				if last != nil || start == nil || start.Chat != ChatUnknown {
					t.Fatalf("%+v %+v", last, start)
				}
				return
			}
			if last == nil || last.SessionID != sid || start == nil || start.Chat != "" {
				t.Fatalf("not known while it ran: %+v %+v\n%s", last, start, errb.String())
			}
		})
	}
}
