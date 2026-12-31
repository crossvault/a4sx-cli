package launch

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// noOverlay is that of a cell that hasn't started yet.
var noOverlay = filepath.Join(os.TempDir(), "a4sx-no-overlay")

// noManaged keeps the settings of the computer that runs the tests out of them.
func noManaged(t *testing.T) string {
	t.Helper()
	policy := policyUnread
	policyUnread = serverPolicy
	t.Cleanup(func() { policyUnread = policy })
	dir, was := t.TempDir(), managedDirs
	managedDirs = func() []string { return []string{dir} }
	t.Cleanup(func() { managedDirs = was })
	return dir
}

func putFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func cellNamed(name string) *cli.Cell {
	var c cli.Cell
	c.Name = name
	return &c
}

func beginsIn(mode string) string { return `{"permissions":{"defaultMode":"` + mode + `"}}` }

func recordOf(t *testing.T, cwd string, args ...string) StartRecord {
	t.Helper()
	o, err := ParseFlagsForOS(append([]string{"--cell", "c"}, args...), "darwin")
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	return startRecord(o, cellNamed("c"), cwd, noOverlay, nil, true, true, time.Unix(5, 0))
}

func TestStartRecordHoldsOnlyWhatIsKnown(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	noManaged(t)
	cwd := t.TempDir()
	for _, c := range []struct {
		args  []string
		flags []string
		mode  string
		other bool
	}{
		{nil, nil, ModeUnnamed, false},
		{[]string{"--local-login", "--no-sandbox"}, []string{"--local-login", "--no-sandbox"}, ModeUnnamed, false},
		{[]string{"--model", "opus"}, []string{"--model", "opus"}, ModeUnnamed, false},
		{[]string{"--", "--model=opus"}, []string{"--model", "opus"}, ModeUnnamed, false},
		{[]string{"--", "--permission-mode", "plan"}, nil, "plan", false},
		{[]string{"--", "--permission-mode=acceptedits"}, nil, "acceptEdits", false},
		{[]string{"--", "--dangerously-skip-permissions"}, nil, "bypassPermissions", false},
		{[]string{"--", "--permission-mode", "strange"}, nil, ModeUnknown, false},
		{[]string{"--", "--continue"}, nil, ModeUnnamed, false},
		{[]string{"--", "--resume", "an-id"}, nil, ModeUnnamed, false},
		{[]string{"--", "do this with s3cret"}, nil, ModeUnnamed, true},
		{[]string{"--", "--allowedTools", "s3cret"}, nil, ModeUnnamed, true},
		{[]string{"--", "--model", "s3cret and more"}, nil, ModeUnnamed, true},
		{[]string{"--env", "K=s3cret"}, nil, ModeUnnamed, true},
		{[]string{"--config", "s3cret"}, nil, ModeUnnamed, true},
		{[]string{"--hold-window", "--only-in-mode", "default"}, nil, ModeUnnamed, false},
	} {
		r := recordOf(t, cwd, c.args...)
		if !slices.Equal(r.Flags, c.flags) || r.Mode != c.mode || r.Other != c.other {
			t.Errorf("%v: %+v", c.args, r)
		}
		if raw, _ := json.Marshal(r); strings.Contains(string(raw), "s3cret") {
			t.Errorf("%v: %s", c.args, raw)
		}
		if want := !c.other && c.mode != ModeUnknown; r.Repeatable() != want {
			t.Errorf("%v: can be repeated: %v", c.args, !want)
		}
	}
	o, _ := ParseFlagsForOS([]string{"--cell", "c"}, "darwin")
	if r := startRecord(o, cellNamed("c"), cwd, noOverlay, []string{cli.EnvPrefix + "CONFIG=x"}, true, false, time.Unix(5, 0)); !r.Other || r.Kind != StartBackground {
		t.Errorf("a config from the environment: %+v", r)
	}
	if (*StartRecord)(nil).Repeatable() {
		t.Error("nothing can't be repeated")
	}
}

func TestTheModeAStartBeginsIn(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	managed, cwd, home := noManaged(t), t.TempDir(), t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", home)
	is := func(step, flag, want string) {
		t.Helper()
		if got := startMode(flag, cwd, noOverlay); got != want {
			t.Errorf("%s: %s, not %s", step, got, want)
		}
	}
	is("nothing", "", "default")
	putFile(t, filepath.Join(home, "settings.json"), "\ufeff"+beginsIn("auto"))
	is("the person's", "", "auto")
	project := filepath.Join(cwd, ".claude", "settings.json")
	putFile(t, project, `{}`)
	is("a folder that says nothing", "", "auto")
	putFile(t, project, beginsIn("auto"))
	is("the folder's, the same", "", "auto")
	putFile(t, project, beginsIn("bypassPermissions"))
	is("a folder can't switch the questions off", "", ModeUnknown)
	putFile(t, project, beginsIn("acceptEdits"))
	is("the folder's", "", "acceptEdits")
	local := filepath.Join(cwd, ".claude", "settings.local.json")
	putFile(t, local, beginsIn("plan"))
	is("the folder's own", "", "plan")
	putFile(t, local, `{"permissions":`)
	is("half a file", "", ModeUnknown)
	for _, flag := range []string{"", "plan"} {
		if m, why := startModeWhy(flag, cwd, noOverlay); m != ModeUnknown || why != ModeDamaged {
			t.Errorf("half a file, option %q: %s %q", flag, m, why)
		}
	}
	putFile(t, local, beginsIn("new"))
	is("a mode of tomorrow", "", ModeUnknown)
	is("a mode of tomorrow, and an option", "acceptEdits", ModeUnknown)
	putFile(t, filepath.Join(managed, "managed-settings.json"), beginsIn("default"))
	is("the administrator's, and a mode of tomorrow", "bypassPermissions", ModeUnknown)
	putFile(t, local, beginsIn("plan"))
	is("the administrator's", "bypassPermissions", "default")
	putFile(t, filepath.Join(managed, "managed-settings.d", "10.json"), beginsIn("plan"))
	putFile(t, filepath.Join(managed, "managed-settings.d", "20.json"), beginsIn("dontAsk"))
	is("the administrator's last", "bypassPermissions", "dontAsk")
	if err := os.Mkdir(filepath.Join(managed, "managed-settings.d", "30.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	is("one that can't be read", "bypassPermissions", ModeUnknown)
	if _, why := startModeWhy("bypassPermissions", cwd, noOverlay); why != ModePolicy {
		t.Errorf("an administrator's that can't be read: %q", why)
	}
}

// The window tells the person to start such a chat once with a mode of its own: after that it has to be one to choose.
// Not with a damaged file: Claude Code asks about that one before it starts, whatever the options say.
func TestAModeInTheOptionsEndsTheUncertainty(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	noManaged(t)
	home := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", home)
	for what, files := range map[string][3]string{
		"the person's are damaged": {`{"permissions":`, "", ModeDamaged},
		"the folder's are damaged": {"", `{"permissions":`, ModeDamaged},
		"both are damaged":         {"[", "[", ModeDamaged},
		"a list":                   {"", "[]", ModeDamaged},
		"a comment":                {"{ // x\n}", "", ModeDamaged},
		"a mode nobody knows":      {beginsIn("new"), "", ModeDamaged},
		"a mode in capitals":       {"", beginsIn("Plan"), ModeDamaged},
		"permissions twice":        {"", `{"permissions":{},"permissions":{"defaultMode":"plan"}}`, ModeDamaged},
		"the mode twice":           {`{"permissions":{"defaultMode":"plan","DefaultMode":"auto"}}`, "", ModeDamaged},
		"the two disagree":         {beginsIn("default"), beginsIn("bypassPermissions"), ModeSettings},
	} {
		cwd := t.TempDir()
		putFile(t, filepath.Join(home, "settings.json"), files[0])
		putFile(t, filepath.Join(cwd, ".claude", "settings.json"), files[1])
		if r := recordOf(t, cwd); r.Repeatable() || r.ModeWhy != files[2] || StartOf(r.Key()) == nil {
			t.Errorf("%s: %+v", what, r)
		}
		file, twice := "", map[string]string{"permissions twice": "permissions", "the mode twice": "defaultMode"}[what]
		if files[2] == ModeDamaged {
			if file = filepath.Join(home, "settings.json"); files[0] == "" {
				file = filepath.Join(cwd, ".claude", "settings.json")
			}
		}
		if r := recordOf(t, cwd); r.BadFile != file || r.BadKey != twice {
			t.Errorf("%s: it's %q, not %q; twice %q", what, r.BadFile, file, r.BadKey)
		}
		flag := []string{"--", "--permission-mode", "default"}
		if r := recordOf(t, cwd, flag...); r.Repeatable() != (files[2] == ModeSettings) || r.Repeatable() && (r.Mode != "default" || r.ModeWhy != "") || StartOf(r.Key()) == nil {
			t.Errorf("%s, with a mode in the options: %+v", what, r)
		}
		putFile(t, filepath.Join(home, "settings.json"), "") // Claude Code takes an empty file
		putFile(t, filepath.Join(cwd, ".claude", "settings.json"), "{}")
		if r := recordOf(t, cwd, flag...); !r.Repeatable() || r.Mode != "default" || r.ModeWhy != "" {
			t.Errorf("%s, repaired: %+v", what, r)
		}
	}
}

// What stands in a damaged file stays there: a4sx writes down which one it is, and a fixed word at most.
func TestNothingOfADamagedFileIsWrittenDown(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	noManaged(t)
	home, cwd := t.TempDir(), t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", home)
	const secret = "made-up-secret-4711"
	for what, text := range map[string]string{
		"cut off":           `{"env":{"TOKEN":"` + secret,
		"a broken line":     "{\n  \"env\": {\"TOKEN\": " + secret + "}\n}",
		"as the mode":       beginsIn(secret),
		"as a name":         `{"` + secret + `":1,}`,
		"permissions twice": `{"permissions":{"allow":["` + secret + `"]},"permissions":"` + secret + `"}`,
	} {
		putFile(t, filepath.Join(home, "settings.json"), text)
		r := recordOf(t, cwd)
		if r.ModeWhy != ModeDamaged {
			t.Errorf("%s: %+v", what, r)
		}
		if err := saveLastStart("secretcell", "ins_secret0001", r); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(AgentStateDir("secretcell"), lastStartFile)
		raw, err := os.ReadFile(file)
		if err != nil || strings.Contains(string(raw), secret) || !strings.Contains(string(raw), `"bad_file"`) {
			t.Errorf("%s: %v\n%s", what, err, raw)
		}
		if fi, err := os.Stat(file); err != nil || !cli.Win() && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", what, fi, err)
		}
	}
}

func TestTheNameOfADamagedFileIsOnlyWhatLaunchWrites(t *testing.T) {
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	for _, c := range []struct {
		why, file, key string
		ok             bool
	}{{ModeDamaged, at("settings.json"), "", true}, {ModeDamaged, at("settings.local.json"), "defaultMode", true}, {ModeSettings, "", "", true},
		{ModeDamaged, "", "", false}, {ModeDamaged, "settings.json", "", false}, {ModeDamaged, at("x.json"), "", false}, {ModeDamaged, at("a\nb") + "/settings.json", "", false},
		{ModeDamaged, at("settings.json"), "run this", false}, {ModeSettings, at("settings.json"), "", false}, {ModePolicy, "", "permissions", false}} {
		r := StartRecord{Kind: StartWindow, Folder: dir, Mode: ModeUnknown, ModeWhy: c.why, BadFile: c.file, BadKey: c.key, Flags: []string{}}
		if got := StartOf(r.Key()) != nil; got != c.ok {
			t.Errorf("%s %q %q: %v", c.why, c.file, c.key, got)
		}
	}
}

func TestLastStartReadsOnlyWhatLaunchWrites(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	noManaged(t)
	cwd := t.TempDir()
	good := recordOf(t, cwd, "--local-login", "--model", "opus", "--", "--permission-mode", "plan")
	if err := saveLastStart("lsread", "ins_ls0001", good); err != nil {
		t.Fatal(err)
	}
	got := LastStart("lsread", "ins_ls0001")
	if got == nil || got.Differs(good) != nil || got.Key() != good.Key() || got.Version != cli.Version || got.At != 5 {
		t.Fatalf("%+v", got)
	}
	want := []string{"launch", "--cell", "lsread", "--mesh", "msh_1", "--hold-window", "--local-login", "--model", "opus", "--only-in-sandbox", "--only-in-mode", "plan", "--only-in-folder", good.FolderID, "--only-with-settings", settingsMark(good.Settings), "--", "--permission-mode", "plan"}
	if args := got.Args("lsread", "msh_1", true); !slices.Equal(args, want) {
		t.Errorf("%q", args)
	}
	if args := strings.Join(got.Args("lsread", "msh_1", false), " "); strings.Contains(args, "--only-in-mode") || strings.Contains(args, "--only-in-folder") || strings.Contains(args, "--only-with-settings") || !strings.HasSuffix(args, "--model opus --only-in-sandbox -- --permission-mode plan") {
		t.Errorf("asked for by the person: %q", args)
	}
	if again := StartOf(got.Key()); again == nil || again.At != 0 || again.Key() != got.Key() || StartOf("") != nil || StartOf("null") != nil || StartOf("{}") != nil {
		t.Errorf("from its key: %+v", again)
	}
	if o, err := ParseFlagsForOS(got.Args("lsread", "msh_1", true)[1:], "darwin"); err != nil || !o.HoldWindow || o.OnlyInMode != "plan" || slices.Contains(o.RawArgs, "--only-in-mode") || slices.Contains(o.RawArgs, "plan") != true {
		t.Errorf("launch reads it as %+v, %v", o, err)
	}
	if LastStart("lsread", "ins_other") != nil || LastStart("lsread", "") != nil || LastStart("nobody", "ins_ls0001") != nil {
		t.Error("a start from nowhere")
	}
	path := filepath.Join(AgentStateDir("lsread"), lastStartFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{
		{`"--local-login"`, `"--dangerously-skip-permissions"`}, {`"--local-login"`, `"--env","A=b"`}, {`"--local-login"`, `"--cell","other"`},
		{`"--local-login"`, `"--","prompt"`}, {`"opus"`, `"a b;c"`}, {`"mode": "plan"`, `"mode": "PLAN"`}, {`"mode": "plan"`, `"mode": ""`}, {`"mode": "plan",`, ``},
		{`"mode": "plan"`, `"mode": "plan", "mode_why": "policy"`}, {`"mode": "plan"`, `"mode": "unnamed"`}, {`"mode": "plan"`, `"mode": "unknown", "mode_why": "x"`}, {`"mode_flag": "plan"`, `"mode_flag": "--x"`},
		{`"kind": "window"`, `"kind": "x"`}, {`"at": 5`, `"at": -5`}, {`"v": 1`, `"v": 2`}, {`"cwd": "`, `"cwd": "x`}, {`{`, ``},
	} {
		bad := strings.Replace(string(raw), c[0], c[1], 1)
		if bad == string(raw) {
			t.Fatalf("%s isn't in %s", c[0], raw)
		}
		putFile(t, path, bad)
		if r := LastStart("lsread", "ins_ls0001"); r != nil {
			t.Errorf("%s: %+v", c[1], r)
		}
	}
	if err := saveLastStart("lsread", "ins_ls0001", good); err != nil || LastStart("lsread", "ins_ls0001") == nil {
		t.Error("a damaged file stays damaged", err)
	}
}

func TestStartsThatAreNotTheSame(t *testing.T) {
	a := StartRecord{Kind: StartWindow, Folder: t.TempDir(), Mode: "default", Flags: []string{"--local-login"}, Sandbox: true}
	b := a
	b.At, b.Version = 9, "other"
	if a.Differs(b) != nil || a.Key() != b.Key() {
		t.Error("the time and the version don't count")
	}
	for _, c := range []struct {
		want   string
		change func(*StartRecord)
	}{{"kind", func(r *StartRecord) { r.Kind = StartBackground }}, {"folder", func(r *StartRecord) { r.FolderID += "1" }}, {"settings", func(r *StartRecord) { r.Settings += "x" }}, {"folder", func(r *StartRecord) { r.Folder += "x" }}, {"mode", func(r *StartRecord) { r.Mode = "auto" }},
		{"mode", func(r *StartRecord) { r.Mode, r.ModeFlag = "auto", "auto" }}, {"options", func(r *StartRecord) { r.ModeFlag = "default" }},
		{"sandbox", func(r *StartRecord) { r.Sandbox = false }}, {"options", func(r *StartRecord) { r.Flags = nil }}, {"options", func(r *StartRecord) { r.Other = true }},
		{"mode sandbox", func(r *StartRecord) { r.Mode, r.Sandbox = "auto", false }}} {
		d := a
		c.change(&d)
		if got := strings.Join(a.Differs(d), " "); got != c.want || a.Key() == d.Key() {
			t.Errorf("%q, not %q", got, c.want)
		}
	}
}

func TestAStartLeavesItsRecord(t *testing.T) {
	noManaged(t)
	_, here, _, _, _ := startThere(t, "reccell", "", "--no-presets", "--", "--permission-mode", "plan")
	r := LastStart("reccell", "ins_there0001")
	if r == nil || !samePath(r.Folder, here) || r.Mode != "plan" || !slices.Contains(r.Flags, "--no-presets") || r.Kind != StartBackground {
		t.Fatalf("%+v", r)
	}
	fi, err := os.Stat(filepath.Join(AgentStateDir("reccell"), lastStartFile))
	if err != nil || !cli.Win() && fi.Mode().Perm() != 0o600 {
		t.Fatal(fi.Mode(), err)
	}
	if rc, _, ranIn, _, errs := startThere(t, "scriptcell", "", "--", "-p", "s3cret"); rc != 0 || ranIn == "" || LastStart("scriptcell", "ins_there0001") != nil {
		t.Errorf("a scripted run is remembered, rc %d\n%s", rc, errs)
	}
}

func TestOnlyInTheModeThatWasAgreed(t *testing.T) {
	noManaged(t)
	rc, _, ranIn, _, errs := startThere(t, "modecell", "", "--only-in-mode", "plan")
	if rc == 0 || ranIn != "" || !strings.Contains(errs, "«plan»") || !strings.Contains(errs, "«default»") || strings.Contains(errs, "--only-in-mode") {
		t.Fatalf("rc %d, ran in %q\n%s", rc, ranIn, errs)
	}
	if LastStart("modecell", "ins_there0001") != nil {
		t.Error("a start that wasn't is remembered")
	}
	if rc, _, ranIn, argv, errs := startThere(t, "modecell", "", "--only-in-mode", "plan", "--", "--permission-mode", "plan"); rc != 0 || ranIn == "" || slices.Contains(argv, "--only-in-mode") {
		t.Fatalf("rc %d, argv %v\n%s", rc, argv, errs)
	}
}

// Claude Code continues a conversation in the mode it was in last. A start that a4sx makes by itself names the agreed one;
// "Open now" names the one that stood there, never a freer one than the settings give now. One typed in a terminal is left as it is, and the record doesn't take the word for the person's own.
func TestTheAgreedModeIsNamedForAContinuedConversation(t *testing.T) {
	noManaged(t)
	for _, c := range []struct {
		args []string
		want []string
		flag string
	}{
		{nil, nil, ""},
		{[]string{"--in-mode", "default"}, []string{"default"}, ""},
		{[]string{"--in-mode", "plan"}, []string{"plan"}, ""},
		{[]string{"--in-mode", "auto"}, []string{"default"}, ""}, // the settings don't say so now
		{[]string{"--in-mode", "bypassPermissions"}, []string{"default"}, ""},
		{[]string{"--in-mode", "x"}, nil, ""},
		{[]string{"--in-mode", "default", "--", "--permission-mode", "plan"}, []string{"plan"}, "plan"},
		{[]string{"--only-in-mode", "default"}, []string{"default"}, ""},
		{[]string{"--only-in-mode", "plan", "--", "--permission-mode", "plan"}, []string{"plan"}, "plan"},
		{[]string{"--only-in-mode", "auto", "--", "--permission-mode=auto"}, []string{"auto"}, "auto"},
	} {
		rc, _, ranIn, argv, errs := startThere(t, "namedcell", "", c.args...)
		if rc != 0 || ranIn == "" {
			t.Fatalf("%q: rc %d\n%s", c.args, rc, errs)
		}
		var got []string
		for i, a := range argv {
			if v, ok := strings.CutPrefix(a, "--permission-mode="); ok {
				got = append(got, v)
			} else if a == "--permission-mode" {
				got = append(got, argv[i+1])
			}
		}
		if r := LastStart("namedcell", "ins_there0001"); !slices.Equal(got, c.want) || r == nil || r.ModeFlag != c.flag {
			t.Errorf("%q: named %q, remembered %+v", c.args, got, r)
		}
	}
}

// Claude Code 2.1.357 begins in auto when nobody names a mode, so that is no "default". What the app starts then is named as
// the normal mode, and a mode that the settings name later is another one, except for exactly that.
func TestNobodyNamedAMode(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	noManaged(t)
	home, cwd := t.TempDir(), t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", home)
	mine, project := filepath.Join(home, "settings.json"), filepath.Join(cwd, ".claude", "settings.json")
	for _, text := range []string{"", "{}", `{"model":"opus","permissions":{"allow":["Read"]}}`, `{"disableAutoMode":"disable"}`} {
		for _, file := range []string{mine, project} {
			putFile(t, file, text)
			if r := recordOf(t, cwd); r.Mode != ModeUnnamed || r.ModeWhy != "" || !r.Repeatable() || StartOf(r.Key()) == nil {
				t.Errorf("%q: %+v", text, r)
			}
			putFile(t, file, "{}")
		}
	}
	r := recordOf(t, cwd)
	if own := strings.Join(r.Args("c", "msh_1", true), " "); !strings.Contains(own, "--only-in-mode unnamed ") || strings.Contains(own, "--permission-mode") {
		t.Errorf("by itself: %s", own)
	}
	if asked := strings.Join(r.Args("c", "msh_1", false), " "); !strings.HasSuffix(asked, "--in-mode default") {
		t.Errorf("asked for: %s", asked)
	}
	own, asked := &Options{OnlyInMode: "default"}, &Options{InMode: "default"}
	for _, o := range []*Options{own, asked} {
		if got := namedModeArgs(o, cwd, noOverlay); !slices.Equal(got, []string{"--permission-mode", "default"}) {
			t.Errorf("named: %q", got)
		}
	}
	for mode, starts := range map[string]bool{"": true, "default": true, "manual": true, "plan": false, "acceptEdits": false, "auto": false, "bypassPermissions": false} {
		for _, file := range []string{mine, project} {
			putFile(t, file, map[bool]string{true: "{}", false: beginsIn(mode)}[mode == ""])
			if err := startsAsAllowed(own, cellNamed("c"), cwd, noOverlay, true); (err == nil) != starts {
				t.Errorf("%s names %q now: %v", filepath.Base(filepath.Dir(file)), mode, err)
			}
			putFile(t, file, "{}")
		}
	}
	// The settings name the normal mode by now. a4sx's own start is still what was ticked; one that the person makes isn't.
	args := r.Args("c", "msh_1", true)[1:]
	for file, mode := range map[string]string{mine: "default", project: "manual"} {
		putFile(t, file, beginsIn(mode))
		o, err := ParseFlagsForOS(args, "darwin")
		if err != nil || !o.AgreedUnnamed || o.OnlyInMode != "default" || !slices.Equal(namedModeArgs(o, cwd, noOverlay), []string{"--permission-mode", "default"}) {
			t.Fatalf("%q: %+v, %v", args, o, err)
		}
		itself := startRecord(o, cellNamed("c"), cwd, noOverlay, nil, true, true, time.Unix(9, 0))
		if itself.Mode != "default" || itself.AsTicked().Differs(r) != nil || itself.AsTicked().Agreed != "" || StartOf(itself.Key()) == nil {
			t.Errorf("by itself: %+v", itself)
		}
		if typed := recordOf(t, cwd); typed.Agreed != "" || !slices.Equal(typed.AsTicked().Differs(r), []string{StartMode}) {
			t.Errorf("by the person: %+v", typed)
		}
		if o.AgreedUnnamed = false; startRecord(o, cellNamed("c"), cwd, noOverlay, nil, true, true, time.Unix(9, 0)).Agreed != "" {
			t.Error("ticked as the normal mode, and the record says otherwise")
		}
		putFile(t, file, "{}")
	}
	for _, bad := range []func(*StartRecord){func(b *StartRecord) { b.Agreed = "plan" }, func(b *StartRecord) { b.Mode = "auto" }, func(b *StartRecord) { b.ModeFlag = "default" }} {
		b := r
		b.Mode, b.Agreed = "default", ModeUnnamed
		if bad(&b); StartOf(b.Key()) != nil {
			t.Errorf("read: %+v", b)
		}
	}
	named := r
	named.Mode = "default"
	if d := r.Differs(named); !slices.Equal(d, []string{StartMode}) || StartOf(named.Key()) == nil {
		t.Errorf("a record that says default is as good as before, and another one: %v", d)
	}
	r.ModeFlag = "plan"
	if StartOf(r.Key()) != nil {
		t.Error("no mode, and one in the options")
	}
}

// The tick was for bypass or auto, as the settings said. Once they say something else, no option of a4sx's brings it back.
func TestAModeTakenOutOfTheSettingsStaysOut(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	noManaged(t)
	home, cwd := t.TempDir(), t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", home)
	settings := filepath.Join(home, "settings.json")
	for _, mode := range []string{"bypassPermissions", "auto", "acceptEdits"} {
		putFile(t, settings, beginsIn(mode))
		own, asked := &Options{OnlyInMode: mode}, &Options{InMode: mode}
		if err := startsAsAllowed(own, cellNamed("c"), cwd, noOverlay, true); err != nil {
			t.Errorf("%s: %v", mode, err)
		}
		if got := namedModeArgs(asked, cwd, noOverlay); !slices.Equal(got, []string{"--permission-mode", mode}) {
			t.Errorf("%s, asked for: %q", mode, got)
		}
		for _, now := range []string{"{}", beginsIn("plan"), `{"permissions":`, `{"permissions":{"defaultMode":"` + mode + `","disableBypassPermissionsMode":"disable"}}`} {
			if mode == "acceptEdits" && strings.Contains(now, "disable") {
				continue
			}
			putFile(t, settings, now)
			if err := startsAsAllowed(own, cellNamed("c"), cwd, noOverlay, true); err == nil {
				t.Errorf("%s, and now %s: a4sx starts it by itself", mode, now)
			}
			if got := namedModeArgs(asked, cwd, noOverlay); !slices.Equal(got, []string{"--permission-mode", "default"}) {
				t.Errorf("%s, and now %s, asked for: %q", mode, now, got)
			}
		}
	}
}

func TestNeverMoreThanWasAllowed(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	noManaged(t)
	cwd, cell := t.TempDir(), cellNamed("c")
	said := func(o Options, sandbox bool) string {
		if err := startsAsAllowed(&o, cell, cwd, noOverlay, sandbox); err != nil {
			return err.Error()
		}
		return ""
	}
	if s := said(Options{OnlyInSandbox: true}, false); !strings.Contains(s, "in a sandbox") {
		t.Errorf("without its sandbox: %q", s)
	}
	if s := said(Options{OnlyInSandbox: true}, false); !strings.Contains(s, "launch --cell c`") {
		t.Errorf("the command: %q", s)
	}
	if s := said(Options{OnlyInSandbox: true, LocalLogin: true}, false); !strings.Contains(s, "launch --cell c --local-login`") {
		t.Errorf("the command, with the person's own sign-in: %q", s)
	}
	if s := said(Options{OnlyInSandbox: true, OnlyInMode: "default"}, true) + said(Options{}, false); s != "" {
		t.Errorf("as allowed: %q", s)
	}
	putFile(t, filepath.Join(cwd, ".claude", "settings.json"), "{")
	for _, mode := range []string{"default", ModeUnknown} {
		if s := said(Options{OnlyInMode: mode}, true); !strings.Contains(s, "can't tell for sure which mode") {
			t.Errorf("%s: %q", mode, s)
		}
	}
}

func TestTheWindowStaysOnlyForAPerson(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	for _, c := range []struct {
		args  []string
		term  func() bool
		waits bool
	}{
		{[]string{"--hold-window", "--cell"}, func() bool { return true }, true},
		{[]string{"--hold-window", "--cell"}, func() bool { return false }, false},
		{[]string{"--hold-window", "--cell"}, nil, false},
		{[]string{"--cell"}, func() bool { return true }, false},
		{[]string{"--cell", "nobody-here", "--", "--hold-window"}, func() bool { return true }, false},
	} {
		in := strings.NewReader("\nrest")
		var out, errb bytes.Buffer
		rc := RunWithDeps(c.args, cli.Streams{Out: &out, Err: &errb}, Deps{Stdin: in, Terminal: c.term, SkipProxy: true})
		if waits := strings.HasSuffix(errb.String(), TextHoldWindow); rc == 0 || waits != c.waits || (in.Len() == 5) == c.waits {
			t.Errorf("%v: rc %d, %d left, said %q", c.args, rc, in.Len(), errb.String())
		}
	}
}

func TestOnlyInTheSameFolder(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	noManaged(t)
	base := resolvedFolder(t.TempDir())
	mine, other := filepath.Join(base, "mine"), filepath.Join(base, "other")
	for _, d := range []string{mine, other} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r := recordOf(t, mine)
	if r.FolderID == "" || r.FolderID == FolderID(other) || !r.SameFolder() || !r.Repeatable() {
		t.Fatalf("%+v", r)
	}
	starts := func(cwd string) string {
		o, err := ParseFlagsForOS(r.Args("c", "msh_1", true)[1:], "darwin")
		if err != nil {
			t.Fatal(err)
		}
		if err := startsAsAllowed(o, cellNamed("c"), cwd, noOverlay, true); err != nil {
			return err.Error()
		}
		return ""
	}
	putFile(t, filepath.Join(mine, "new"), "x")
	if s := starts(mine); s != "" || !r.SameFolder() {
		t.Fatalf("something new in the folder: %q", s)
	}
	if err := os.Rename(mine, mine+"-away"); err != nil {
		t.Fatal(err)
	}
	refused := func(step, cwd string) {
		t.Helper()
		if s := starts(cwd); !strings.Contains(s, "still the same folder") || r.SameFolder() {
			t.Errorf("%s: %q, the same: %v", step, s, r.SameFolder())
		}
	}
	refused("it's gone", mine)
	if err := os.Mkdir(mine, 0o700); err != nil {
		t.Fatal(err)
	}
	refused("a new one with its name", mine)
	if err := os.Remove(mine); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, mine); err != nil {
		t.Skip(err) // Windows without the right to make links
	}
	refused("a link to another project", resolvedFolder(mine))
	if err := os.Remove(mine); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(mine+"-away", mine); err != nil {
		t.Fatal(err)
	}
	if r.SameFolder() {
		t.Error("a link in its place counts as the folder")
	}
	r.FolderID = ""
	if r.Repeatable() || starts(other) == "" {
		t.Error("a folder that nobody can tell apart is started in")
	}
}

func TestOnlyWithTheSameSettingsFolder(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	noManaged(t)
	cwd, own := t.TempDir(), filepath.Join(t.TempDir(), "my «settings»")
	usual := UserClaudeDir()
	t.Setenv("CLAUDE_CONFIG_DIR", own)
	r := recordOf(t, cwd)
	args := r.Args("c", "msh_1", true)
	if r.Settings != resolvedFolder(own) || !r.Repeatable() || strings.Contains(strings.Join(args, " "), "settings»") {
		t.Fatalf("%+v %q", r, args)
	}
	o, err := ParseFlagsForOS(args[1:], "darwin")
	if err != nil || strings.Contains(strings.Join(o.RawArgs, " "), "--only") {
		t.Fatal(err, o.RawArgs)
	}
	if err := startsAsAllowed(o, cellNamed("c"), cwd, noOverlay, true); err != nil {
		t.Errorf("with the same: %v", err)
	}
	for _, d := range []string{usual, "relative"} {
		t.Setenv("CLAUDE_CONFIG_DIR", d)
		if err := startsAsAllowed(o, cellNamed("c"), cwd, noOverlay, true); err == nil || !strings.Contains(err.Error(), "another Claude Code settings folder") {
			t.Errorf("%s: %v", d, err)
		}
	}
	if r = recordOf(t, cwd); r.Repeatable() {
		t.Error("a folder that depends on where a4sx is started can't be found again")
	}
}

func TestAModeIsReadOnlyWhereNobodyCanReadItOtherwise(t *testing.T) {
	file := filepath.Join(t.TempDir(), "settings.json")
	for text, want := range map[string]string{
		beginsIn("plan"): "plan", beginsIn("manual"): "default", `{"model":"x","permissions":{"allow":["a"],"defaultMode":"auto"},"x":[{}]}`: "auto",
		`{"permissions":{"defaultMode":null}}`: "", `{"permissions":null}`: "", `{"permissions":{}}`: "", `{"other":{"defaultMode":"plan"}}`: "", `{}`: "",
		`{"permissions":{"defaultMode":"bypassPermissions","DefaultMode":"default"}}`: ModeUnknown, `{"permissions":{"DefaultMode":"default","defaultMode":"plan"}}`: ModeUnknown,
		`{"permissions":{"defaultMode":"plan","defaultMode":"plan"}}`: ModeUnknown, `{"permissions":{"defaultMode":"plan","defaultMode":null}}`: ModeUnknown,
		`{"permissions":{"defaultMode":"plan","\u0064efaultMode":"auto"}}`: ModeUnknown, `{"permissions":{"defaultmode":"plan"}}`: ModeUnknown,
		`{"permissions":{"defaultMode":"auto"},"Permissions":{}}`: ModeUnknown, `{"permissions":{"defaultMode":"auto"},"permissions":{}}`: ModeUnknown,
		beginsIn("Plan"): ModeUnknown, beginsIn(" plan"): ModeUnknown, beginsIn(""): ModeUnknown, `{"permissions":{"defaultMode":1}}`: ModeUnknown,
		`{"permissions":[]}`: ModeUnknown, `[]`: ModeUnknown, `null`: ModeUnknown, `{} {}`: ModeUnknown, `{"permissions":{"defaultMode":"plan"}`: ModeUnknown,
	} {
		putFile(t, file, text)
		if got := settingsMode(file); got != want {
			t.Errorf("%s: %q, not %q", text, got, want)
		}
	}
}

func TestStartOfDropsLegacyRouterFlag(t *testing.T) {
	if got := repeatable(&Options{LocalLogin: true, Router: true, NoPresets: true}); slices.Contains(got, "--a4sx-router") {
		t.Fatalf("repeatable() must not emit --a4sx-router: %v", got)
	}
	cwd := t.TempDir()
	cases := []struct {
		name      string
		inFlags   []string
		wantFlags []string
	}{
		{
			name:      "router_only",
			inFlags:   []string{"--a4sx-router"},
			wantFlags: nil,
		},
		{
			name:      "router_with_other_flags",
			inFlags:   []string{"--local-login", "--a4sx-router", "--no-presets"},
			wantFlags: []string{"--local-login", "--no-presets"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := StartRecord{
				Kind:    StartWindow,
				Folder:  cwd,
				Mode:    "plan",
				Flags:   tc.inFlags,
				Sandbox: true,
			}
			raw, err := json.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			got := StartOf(string(raw))
			if got == nil {
				t.Fatalf("StartOf returned nil for older record with %v", tc.inFlags)
			}
			if !slices.Equal(got.Flags, tc.wantFlags) {
				t.Fatalf("got.Flags = %v, want %v", got.Flags, tc.wantFlags)
			}
			args := got.Args("c1", "msh_0123456789abcdef0123456789abcdef", false)
			if slices.Contains(args, "--a4sx-router") {
				t.Fatalf("Args still contains --a4sx-router: %v", args)
			}
			// Verify the generated launch flags parse cleanly without hitting deferredRefusals.
			if _, err := ParseFlagsForOS(args[1:], "darwin"); err != nil {
				t.Fatalf("ParseFlagsForOS(%v) unexpected error: %v", args[1:], err)
			}
		})
	}
}
