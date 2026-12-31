package install

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestPathWithinRespectsTheFolderBorder(t *testing.T) {
	for _, c := range []struct {
		dir, p  string
		windows bool
		want    bool
	}{
		{`C:\a4sx`, `C:\a4sx\a4sx.exe`, true, true},
		{`C:\a4sx`, `c:\A4SX\bin\a4sx.exe`, true, true},
		{`C:\Jörg Ä`, `C:\JÖRG ä\a4sx.exe`, true, true},
		{`C:\`, `C:\a4sx.exe`, true, true},
		{`C:\a4sx`, `C:\a4sx2\a4sx.exe`, true, false},
		{`C:\a4sx2`, `C:\a4sx\a4sx.exe`, true, false},
		{`C:\a4sx`, `D:\a4sx\a4sx.exe`, true, false},
		{`C:\a4sx`, `C:\a4sx`, true, false},
		{"/opt/a4sx", "/opt/a4sx/a4sx", false, true},
		{"/opt/a4sx", "/opt/a4sx2/a4sx", false, false},
		{"/opt/a4sx", "/opt/A4SX/a4sx", false, false},
	} {
		if got := pathWithin(c.dir, c.p, c.windows); got != c.want {
			t.Errorf("pathWithin(%q, %q, %v) = %v", c.dir, c.p, c.windows, got)
		}
	}
}

func TestPointsIntoResolvesLinks(t *testing.T) {
	root := t.TempDir()
	own, other := filepath.Join(root, "own"), filepath.Join(root, "other")
	for _, d := range []string{own, other} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		writeFakeA4sxBinary(t, d, "a4sx", "x")
	}
	check := func(dir, p string, in, ok bool) {
		t.Helper()
		if gotIn, gotOK := PointsInto(dir, p); gotIn != in || gotOK != ok {
			t.Errorf("PointsInto(%q, %q) = %v, %v, want %v, %v", dir, p, gotIn, gotOK, in, ok)
		}
	}
	check(own, filepath.Join(own, "a4sx"), true, true)
	check(own, filepath.Join(own, "gone", "a4sx"), true, true) // its program is missing: still ours
	check(own, filepath.Join(other, "a4sx"), false, true)
	check(own, filepath.Join(root, "gone", "a4sx"), false, true)
	check(own, filepath.Join(own, "..", "other", "a4sx"), false, true)
	check(own, filepath.Join(own, "a4sx", "below-a-file"), true, true)
	check(own, "a4sx", false, false)
	check(own, "", false, false)
	check("", filepath.Join(own, "a4sx"), false, false)
	check(own, filepath.Join(root, "o\uFFFDn", "a4sx"), false, false)

	if !canCreateTestSymlink(t) {
		return
	}
	link := func(target, name string) string {
		p := filepath.Join(root, name)
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	toOwn := link(own, "to-own")
	check(own, filepath.Join(toOwn, "a4sx"), true, true)
	check(own, filepath.Join(toOwn, "gone"), true, true)
	check(toOwn, filepath.Join(own, "a4sx"), true, true)
	check(filepath.Join(toOwn, "gone"), filepath.Join(own, "gone", "a4sx"), true, true) // a folder that is gone itself
	check(own, filepath.Join(link(other, "own/out"), "a4sx"), false, true)              // a link in our folder that leads out of it
	loop := link(filepath.Join(root, "loop"), "loop")
	if runtime.GOOS != "windows" {
		check(own, filepath.Join(loop, "a4sx"), false, false)
	}
}

const ownerTestUser = "S-1-5-21-9-8-7-1009"

// twoCopies are two installed copies of one user that share the Run value and the task.
type twoCopies struct {
	t        *testing.T
	reg      *memReg
	tasks    *memTaskRunner
	src      string
	stateDir string
	task     string
}

func newTwoCopies(t *testing.T) *twoCopies {
	t.Helper()
	task, err := WatchdogTaskNameForUser(ownerTestUser)
	if err != nil {
		t.Fatal(err)
	}
	return &twoCopies{t: t, reg: newMemReg(), tasks: newMemTaskRunner(), src: writeFakeSourceExe(t, t.TempDir(), []byte("x")),
		stateDir: t.TempDir(), task: task}
}

func (c *twoCopies) install(dir string) {
	c.t.Helper()
	if _, err := Install(InstallOptions{InstallDir: dir, SourceExe: c.src, SkipStartMenu: true, StateDir: c.stateDir,
		EnableAutostart: true, EnableWatchdogTask: true, TaskUserID: ownerTestUser, Reg: c.reg, TaskRunner: c.tasks}); err != nil {
		c.t.Fatalf("Install(%s): %v", dir, err)
	}
}

func (c *twoCopies) uninstall(dir string, runner TaskRunner, reg RegBackend) *UninstallResult {
	c.t.Helper()
	res, err := Uninstall(UninstallOptions{InstallDir: dir, StateDir: c.stateDir, SkipStopProxies: true, Reg: reg, TaskRunner: runner})
	if err != nil {
		c.t.Fatalf("Uninstall(%s): %v", dir, err)
	}
	if _, err := os.Stat(filepath.Join(dir, ExeName())); !os.IsNotExist(err) {
		c.t.Fatalf("%s is still there: %v", dir, err)
	}
	return res
}

// pointTo checks that both entries are there and start the copy in dir ("": that there are none).
func (c *twoCopies) pointTo(dir string) {
	c.t.Helper()
	run, hasRun := c.reg.vals[RunKeyPath+`\`+RunValueName]
	raw, hasTask := c.tasks.created[c.task]
	if dir == "" {
		if hasRun || hasTask {
			c.t.Fatalf("entries left: run=%q task=%v", run, hasTask)
		}
		return
	}
	exe := filepath.Join(dir, ExeName())
	if cmd, _ := extractTaskCommand(decodeTaskXMLToUTF8(raw)); cmd != exe {
		c.t.Fatalf("the task starts %q, want %q", cmd, exe)
	}
	if run != `"`+exe+`" orchestrate` {
		c.t.Fatalf("the Run value is %q, want %q", run, exe)
	}
}

func (c *twoCopies) kept(dir string) []KeptEntry {
	return []KeptEntry{{Kind: EntryRunValue, Name: RunValueName, Dir: dir}, {Kind: EntryTask, Name: c.task, Dir: dir}}
}

func wantKept(t *testing.T, got, want []KeptEntry) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("kept entries %+v, want %+v", got, want)
	}
}

func TestUninstallLeavesTheEntriesOfAnotherCopy(t *testing.T) {
	for _, names := range [][2]string{{"a4sx", "a4sx2"}, {"a4sx2", "a4sx"}, {"Jörg Müller ß", "Jörg Müller é ñ"}} {
		t.Run(names[0], func(t *testing.T) {
			root := t.TempDir()
			older, newer := filepath.Join(root, names[0]), filepath.Join(root, names[1])

			c := newTwoCopies(t) // the older one goes: the newer one keeps starting
			c.install(older)
			c.install(newer)
			res := c.uninstall(older, c.tasks, c.reg)
			wantKept(t, res.KeptEntries, c.kept(newer))
			if res.RemovedTask != "" || len(res.RemovedReg) != 0 || len(c.tasks.deleted) != 0 || len(c.reg.deleted) != 0 {
				t.Fatalf("removed another copy's entry: %+v", res)
			}
			c.pointTo(newer)
			res = c.uninstall(newer, c.tasks, c.reg)
			wantKept(t, res.KeptEntries, nil)
			if res.RemovedTask != c.task || len(res.RemovedReg) != 1 {
				t.Fatalf("own entries not removed: %+v", res)
			}
			c.pointTo("")

			c = newTwoCopies(t) // the newer one goes: its entries go, and the older one's uninstall finds none
			c.install(older)
			c.install(newer)
			wantKept(t, c.uninstall(newer, c.tasks, c.reg).KeptEntries, nil)
			c.pointTo("")
			c.tasks.failDelete = errors.New("no such task")
			res = c.uninstall(older, c.tasks, c.reg)
			wantKept(t, res.KeptEntries, nil)
			if res.RemovedTask != "" {
				t.Fatalf("reported a task that wasn't there: %+v", res)
			}
		})
	}
}

func TestUninstallOfTheSameCopyAgainIsAsBefore(t *testing.T) {
	c := newTwoCopies(t)
	dir := filepath.Join(t.TempDir(), "a4sx")
	c.install(dir)
	c.install(dir)
	c.pointTo(dir)
	if err := os.Remove(filepath.Join(dir, ExeName())); err != nil { // its program is gone already
		t.Fatal(err)
	}
	res := c.uninstall(dir, c.tasks, c.reg)
	wantKept(t, res.KeptEntries, nil)
	if res.RemovedTask != c.task {
		t.Fatalf("own task not removed: %+v", res)
	}
	c.pointTo("")
}

// Backends that can't read.
type (
	blindTasks struct{ TaskRunner }
	blindReg   struct{ RegBackend }
)

func TestAnEntryThatCantBeReadStays(t *testing.T) {
	for name, blind := range map[string]func(c *twoCopies) (TaskRunner, RegBackend){
		"error": func(c *twoCopies) (TaskRunner, RegBackend) {
			c.tasks.failQuery, c.reg.failRead = errors.New("denied"), errors.New("denied")
			return c.tasks, c.reg
		},
		"no reader": func(c *twoCopies) (TaskRunner, RegBackend) { return blindTasks{c.tasks}, blindReg{c.reg} },
		"unclear": func(c *twoCopies) (TaskRunner, RegBackend) {
			c.tasks.created[c.task] = []byte("<Task><Actions><Exec><Command>a4sx.exe</Command></Exec></Actions></Task>")
			c.reg.vals[RunKeyPath+`\`+RunValueName] = "a4sx.exe orchestrate"
			return c.tasks, c.reg
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := newTwoCopies(t)
			dir := filepath.Join(t.TempDir(), "a4sx")
			c.install(dir)
			tasks, reg := blind(c)
			off, err := DisableAutostart(DisableAutostartOptions{InstallDir: dir, TaskUserID: ownerTestUser, Reg: reg, TaskRunner: tasks})
			if err != nil {
				t.Fatal(err)
			}
			wantKept(t, off.KeptEntries, c.kept(""))
			if off.RegistryRemoved || off.ScheduledTaskRemoved {
				t.Fatalf("reported as removed: %+v", off)
			}
			// It stays recorded, so the uninstall names it again.
			wantKept(t, c.uninstall(dir, tasks, reg).KeptEntries, c.kept(""))
			if len(c.tasks.created) != 1 || len(c.reg.vals) != 1 || len(c.tasks.deleted)+len(c.reg.deleted) != 0 {
				t.Fatal("an entry that couldn't be told was removed")
			}
			if !WatchdogTaskStays(c.task, dir, tasks) {
				t.Fatal("its task would be ended")
			}
		})
	}
}

func TestDisableAutostartLeavesTheEntriesOfAnotherCopy(t *testing.T) {
	c := newTwoCopies(t)
	root := t.TempDir()
	older, newer := filepath.Join(root, "a4sx"), filepath.Join(root, "a4sx2")
	c.install(older)
	c.install(newer)
	off := func(dir string) *DisableAutostartResult {
		t.Helper()
		res, err := DisableAutostart(DisableAutostartOptions{InstallDir: dir, TaskUserID: ownerTestUser, Reg: c.reg, TaskRunner: c.tasks})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res := off(older)
	wantKept(t, res.KeptEntries, c.kept(newer))
	if res.RegistryRemoved || res.ScheduledTaskRemoved {
		t.Fatalf("reported as removed: %+v", res)
	}
	c.pointTo(newer)
	if m, err := ReadManifest(filepath.Join(older, ManifestFileName)); err != nil || m.ScheduledTask != "" || len(m.RegistryValues) != 0 {
		t.Fatalf("the older copy still records them: %+v %v", m, err)
	}
	if !WatchdogTaskStays(c.task, older, c.tasks) || WatchdogTaskStays(c.task, newer, c.tasks) {
		t.Fatal("whose task may be ended is wrong")
	}
	for range 2 { // and a second time, with none there
		res = off(newer)
		wantKept(t, res.KeptEntries, nil)
		if !res.RegistryRemoved || !res.ScheduledTaskRemoved {
			t.Fatalf("own entries not removed: %+v", res)
		}
		c.pointTo("")
	}
	if WatchdogTaskStays(c.task, older, c.tasks) {
		t.Fatal("no task is no reason to skip")
	}
}

func TestRunValueForms(t *testing.T) {
	root := t.TempDir()
	own, other := filepath.Join(root, "own"), filepath.Join(root, "other")
	exe := filepath.Join(own, "a4sx.exe")
	for val, want := range map[string]entryOwner{
		`"` + exe + `" --hidden`: entryOurs,
		` "` + exe + `"`:         entryOurs,
		exe:                      entryOurs,
		`"` + filepath.Join(other, "a4sx.exe") + `" --hidden`: entryOther,
		`"` + exe:         entryUnknown,
		exe + " --hidden": entryUnknown,
		`"%LOCALAPPDATA%\Programs\a4sx\a4sx.exe" orchestrate`: entryUnknown,
		"": entryUnknown,
	} {
		reg := newMemReg()
		reg.vals[RunKeyPath+`\`+RunValueName] = val
		if got, _ := runValueOwner(reg, RunKeyPath, RunValueName, own); got != want {
			t.Errorf("Run value %q: %v, want %v", val, got, want)
		}
	}
}

// testCodePage prints as a Windows code page does: the letters in m, and what it lacks as another letter or "?".
func testCodePage(m map[rune]byte, near map[rune]byte) (codePage, func(string) []byte) {
	encode := func(s string) (out []byte) {
		for _, r := range s {
			b, ok := m[r]
			switch {
			case r < 0x80:
				b = byte(r)
			case !ok && near[r] != 0:
				b = near[r]
			case !ok:
				b = '?'
			}
			out = append(out, b)
		}
		return out
	}
	decode := func(raw []byte) string {
		var b strings.Builder
		for _, c := range raw {
			r := rune(c)
			if c >= 0x80 {
				r = '¤'
				for k, v := range m {
					if v == c {
						r = k
					}
				}
			}
			b.WriteRune(r)
		}
		return b.String()
	}
	return codePage{decode: decode, roundTrip: func(s string) string { return decode(encode(s)) }}, encode
}

func TestTaskPathInTheConsolesCodePage(t *testing.T) {
	oem := map[rune]byte{'ä': 0x84, 'ö': 0x94, 'ü': 0x81, 'Ä': 0x8E, 'Ö': 0x99, 'Ü': 0x9A, 'ß': 0xE1, 'é': 0x82, 'ñ': 0xA4, 'ç': 0x87, 'å': 0x86}
	cp850 := map[rune]byte{'Á': 0xB5, 'ã': 0xC6, 'ø': 0x9B}
	cp1252 := map[rune]byte{}
	for r := range oem {
		cp850[r], cp1252[r] = oem[r], byte(r)
	}
	for _, r := range "Áãø" {
		cp1252[r] = byte(r)
	}
	near := map[rune]byte{'Á': 'A', 'ã': 'a', 'ł': 'l'}
	p437, enc437 := testCodePage(oem, near)
	p850, enc850 := testCodePage(cp850, near)
	p1252, enc1252 := testCodePage(cp1252, near)
	utf16le := func(s string) []byte { return EncodeUTF16LE(s) }
	utf8Text := func(s string) []byte { return []byte(s) }

	root := t.TempDir()
	western := "Jörg Müller äÄÖÜß é ñ ç å"
	for _, c := range []struct {
		name        string
		encode      func(string) []byte
		pages       []codePage
		own, starts string
		want        entryOwner
	}{
		{"437", enc437, []codePage{p437}, western, western, entryOurs},
		{"850", enc850, []codePage{p850}, western + "Áãø", western + "Áãø", entryOurs},
		{"1252", enc1252, []codePage{p1252, p850}, western + "Áãø", western + "Áãø", entryOurs},
		{"printed in the second page", enc850, []codePage{p1252, p850}, western, western, entryOurs},
		{"UTF-8", utf8Text, []codePage{p850}, western + "ł漢", western + "ł漢", entryOurs},
		{"UTF-16", utf16le, []codePage{p850}, western + "ł漢", western + "ł漢", entryOurs},
		{"437, another copy", enc437, []codePage{p437}, western, western + "2", entryOther},
		{"850, another copy", enc850, []codePage{p850}, western, "Jorg", entryOther},
		{"1252, another copy", enc1252, []codePage{p1252}, "Jorg", western, entryOther},
		{"437 lacks a letter: printed as its nearest", enc437, []codePage{p437}, "Áron", "Áron", entryUnknown},
		{"850 lacks a letter: printed as its nearest", enc850, []codePage{p850}, "Paweł", "Paweł", entryUnknown},
		{"the other copy looks like that", enc850, []codePage{p850}, "Paweł", "Pawel", entryUnknown},
		{"850 lacks a letter: printed as ?", enc850, []codePage{p850}, "漢", "漢", entryUnknown},
		{"another copy's letters are lost", enc850, []codePage{p850}, "a4sx", "漢", entryUnknown},
		{"no page", enc850, nil, western, western, entryUnknown},
	} {
		t.Run(c.name, func(t *testing.T) {
			own, exe := filepath.Join(root, c.own), filepath.Join(root, c.starts, "a4sx.exe")
			raw := c.encode("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task><Actions Context=\"Author\"><Exec><Command>" + exe +
				"</Command><Arguments>orchestrate</Arguments></Exec></Actions></Task>")
			got, dir := taskXMLOwner(raw, own, c.pages)
			if got != c.want {
				t.Fatalf("got %v (%q), want %v", got, dir, c.want)
			}
			if c.want == entryOther && dir != filepath.Dir(exe) {
				t.Fatalf("named %q, want %q", dir, filepath.Dir(exe))
			}
		})
	}
}

func TestATaskWithSeveralActionsCantBeTold(t *testing.T) {
	dir := t.TempDir()
	exe := func(p string) string { return "<Exec><Command>" + p + "</Command></Exec>" }
	own := exe(`"` + filepath.Join(dir, "a4sx.exe") + `"`)
	for xml, want := range map[string]entryOwner{
		"<Task><Actions>" + own + "</Actions></Task>":               entryOurs,
		"<Task><Actions>" + own + exe("/x/y") + "</Actions></Task>": entryUnknown,
		"<Task><Actions></Actions></Task>":                          entryUnknown,
		"<Task><Actions>" + own:                                     entryUnknown,
		"":                                                          entryUnknown,
	} {
		if got, _ := taskXMLOwner([]byte(xml), dir, nil); got != want {
			t.Errorf("%q: %v, want %v", xml, got, want)
		}
	}
}

func TestMacCopiesLeaveEachOthersLaunchAgent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs POSIX program paths")
	}
	_, first, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	second := first + "2"
	allowedBundleParentsFunc = func() []string { return []string{first, second} }
	src := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "v1")
	plist := filepath.Join(plistDir, WatchdogLaunchAgentLabel+".plist")
	var runner *memLaunchAgentRunner
	installBoth := func() {
		t.Helper()
		runner = newMemLaunchAgentRunner()
		for _, dir := range []string{first, second} {
			if _, err := InstallMacOS(MacInstallOptions{AppsDir: dir, LaunchAgentsDir: plistDir, LogsDir: logsDir, SourceExe: src,
				Version: "1.0.0", InstallLaunchAgent: true, LaunchAgentConsent: true, LaunchAgentRunner: runner, SkipCLISymlink: true}); err != nil {
				t.Fatalf("InstallMacOS(%s): %v", dir, err)
			}
		}
		runner.bootedOut = nil
	}
	uninstall := func(dir string) *MacUninstallResult {
		t.Helper()
		res, err := UninstallMacOS(MacUninstallOptions{AppsDir: dir, CLISymlinkPath: binLink, LaunchAgentsDir: plistDir, LaunchAgentRunner: runner})
		if err != nil || !res.BundleRemoved {
			t.Fatalf("UninstallMacOS(%s): %+v %v", dir, res, err)
		}
		return res
	}
	off := func(dir string) *MacDisableAutostartResult {
		t.Helper()
		res, err := DisableMacOSAutostart(MacDisableAutostartOptions{AppsDir: dir, LaunchAgentsDir: plistDir, LaunchAgentRunner: runner})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	stays := func(removed bool, kept []KeptEntry, dir string) {
		t.Helper()
		wantKept(t, kept, []KeptEntry{{Kind: EntryLaunchAgent, Name: WatchdogLaunchAgentLabel, Path: plist, Dir: dir}})
		if _, err := os.Lstat(plist); err != nil || removed || len(runner.bootedOut) != 0 {
			t.Fatalf("not left alone: removed=%v bootout=%v %v", removed, runner.bootedOut, err)
		}
	}
	goes := func(removed bool, kept []KeptEntry) {
		t.Helper()
		wantKept(t, kept, nil)
		if _, err := os.Lstat(plist); !os.IsNotExist(err) || !removed || len(runner.bootedOut) != 1 {
			t.Fatalf("own LaunchAgent not removed: removed=%v bootout=%v %v", removed, runner.bootedOut, err)
		}
	}
	bundle := filepath.Join(second, DefaultMacAppDirName)

	installBoth() // the older one goes, then the newer one
	d := off(first)
	stays(d.LaunchAgentRemoved, d.KeptEntries, bundle)
	u := uninstall(first)
	stays(u.LaunchAgentRemoved, u.KeptEntries, bundle)
	u = uninstall(second)
	goes(u.LaunchAgentRemoved, u.KeptEntries)

	installBoth() // the newer one goes, then the older one
	d = off(second)
	goes(d.LaunchAgentRemoved, d.KeptEntries)
	if u = uninstall(second); u.LaunchAgentRemoved || u.KeptEntries != nil {
		t.Fatalf("no LaunchAgent, but %+v", u)
	}
	if u = uninstall(first); u.LaunchAgentRemoved || u.KeptEntries != nil {
		t.Fatalf("no LaunchAgent, but %+v", u)
	}

	installBoth() // the bundle was deleted by hand before
	if err := os.Remove(MacAppBundleCLIBinary(bundle)); err != nil {
		t.Fatal(err)
	}
	u = uninstall(second)
	goes(u.LaunchAgentRemoved, u.KeptEntries)

	for name, content := range map[string]string{"binary": "bplist00\x01", "no program": "<plist><dict></dict></plist>",
		"relative": "<plist><dict><key>Program</key><string>a4sx</string></dict></plist>", "too large": "<plist><dict><key>Program</key><string>" + MacAppBundleCLIBinary(bundle) + "</string></dict></plist>" + strings.Repeat(" ", maxLaunchAgentPlistBytes)} {
		installBoth()
		if err := os.WriteFile(plist, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Log(name)
		d = off(second)
		stays(d.LaunchAgentRemoved, d.KeptEntries, "")
		u = uninstall(second)
		stays(u.LaunchAgentRemoved, u.KeptEntries, "")
	}
	installBoth()
	if err := os.Rename(plist, plist+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(plist+".real", plist); err != nil {
		t.Fatal(err)
	}
	// Symlinked plist is refused fail-closed with ErrUnsafePath before mutating anything.
	_, err := UninstallMacOS(MacUninstallOptions{AppsDir: second, CLISymlinkPath: binLink, LaunchAgentsDir: plistDir, LaunchAgentRunner: runner})
	if !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("symlink plist: got %v, want ErrUnsafePath", err)
	}
	if _, statErr := os.Lstat(plist); statErr != nil {
		t.Fatalf("symlink plist should remain untouched: %v", statErr)
	}
}

func TestPlistProgram(t *testing.T) {
	args := "<key>ProgramArguments</key><array><string>/a &amp; b/a4sx</string><string>--hidden</string></array>"
	for in, want := range map[string]string{
		args: "/a & b/a4sx",
		args + "<key>Program</key><string>/c/a4sx</string>":                                         "/c/a4sx",
		"<key>EnvironmentVariables</key><dict><key>Program</key><string>/no</string></dict>" + args: "/a & b/a4sx",
		"<key>Label</key><string>/no</string>":                                                      "",
	} {
		if got, ok := plistProgram([]byte(`<?xml version="1.0"?><plist version="1.0"><dict>` + in + "</dict></plist>")); got != want || ok != (want != "") {
			t.Errorf("%s: %q %v, want %q", in, got, ok, want)
		}
	}
}

// The same folder under another name: /proc/self/root/<dir> is <dir>, but no part of the text says so.
func TestTheSameFolderInAnotherSpellingCounts(t *testing.T) {
	dir := t.TempDir()
	again := filepath.Join("/proc/self/root", dir)
	if _, err := os.Stat(again); err != nil {
		t.Skip("this system has no /proc/self/root")
	}
	if !liesUnderSameFolder(dir, filepath.Join(again, "bin", "a4sx")) {
		t.Error("the same folder in another spelling was not recognized")
	}
	if liesUnderSameFolder(dir, filepath.Join(filepath.Dir(again), "other", "a4sx")) {
		t.Error("the folder beside it counted as the same")
	}
}
