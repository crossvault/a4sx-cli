package launch

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func TestEachRefusalHasItsReason(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	noManaged(t)
	home, cwd := resolvedFolder(t.TempDir()), t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", home)
	settings := filepath.Join(home, "settings.json")
	for name, c := range map[string]struct {
		o        Options
		settings string
		want     Refusal
		says     string
	}{
		"sandbox":  {Options{OnlyInSandbox: true}, "{}", Refusal{Why: StartSandbox}, "in a sandbox"},
		"folder":   {Options{OnlyInFolder: "x"}, "{}", Refusal{Why: StartFolder}, "the same folder"},
		"settings": {Options{OnlySettings: "x"}, "{}", Refusal{Why: StartSettings}, "settings folder"},
		"mode":     {Options{OnlyInMode: "default"}, beginsIn("plan"), Refusal{Why: StartMode}, "«plan»"},
		"switch":   {Options{OnlyInMode: "auto"}, `{"permissions":{"defaultMode":"auto","disableAutoMode":"disable"}}`, Refusal{Why: ModeUnknown}, "can't tell for sure"},
		"damaged":  {Options{OnlyInMode: "default"}, "{", Refusal{Why: ModeDamaged, BadFile: settings}, "can't read this Claude Code settings file: "},
		"twice":    {Options{OnlyInMode: "default"}, `{"permissions":{},"permissions":{}}`, Refusal{Why: ModeDamaged, BadFile: settings, BadKey: "permissions"}, "«permissions» stands there twice."},
	} {
		putFile(t, settings, c.settings)
		err := startsAsAllowed(&c.o, cellNamed("c"), cwd, noOverlay, false)
		var no notAsAllowed
		var said *cli.ExitError
		if !errors.As(err, &no) || no.Refusal != c.want || !errors.As(err, &said) || !strings.Contains(said.Error(), c.says) || strings.Contains(said.Error(), "{") {
			t.Errorf("%s: %+v %v", name, no.Refusal, err)
		}
		if damaged := strings.Contains(err.Error(), "can't read this"); damaged != (c.want.Why == ModeDamaged) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Nobody has to close a window for a start that a4sx refused itself, and the app can say why.
func TestARefusedStartLeavesItsReasonAndNoWindow(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	noManaged(t)
	resetCellsStore(t)
	home, cwd := resolvedFolder(t.TempDir()), resolvedFolder(t.TempDir())
	t.Setenv("CLAUDE_CONFIG_DIR", home)
	const cell, iid = "nocell", "ins_no000001"
	bin := buildFakeHelper(t)
	writeStoredCellFixture(t, "msh_no1", cell, iid, "127.0.0.1:19999", "a4sx_cellkey_no_1234567890")
	start := func(args []string) (ran, waited bool, rc int) {
		t.Helper()
		report := filepath.Join(t.TempDir(), "r.json")
		in := strings.NewReader("\nrest")
		var out, errb bytes.Buffer
		rc = RunWithDeps(args, cli.Streams{Out: &out, Err: &errb}, Deps{ClaudeBin: bin, SkipProxy: true, Cwd: cwd, Stdin: in, Terminal: func() bool { return true },
			Env: append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+report)})
		_, err := os.Stat(report)
		return err == nil, strings.HasSuffix(errb.String(), TextHoldWindow), rc
	}
	if ran, waited, rc := start(lastArgs(cell)); !ran || waited || rc != 0 {
		t.Fatal(ran, waited, rc)
	}
	first := LastStart(cell, iid)
	own := first.Args(cell, "msh_no1", true)[1:]
	putFile(t, filepath.Join(home, "settings.json"), beginsIn("plan"))
	marks := map[string]bool{}
	for range 2 {
		if ran, waited, rc := start(own); ran || waited || rc == 0 {
			t.Fatal(ran, waited, rc)
		}
		r := LastStart(cell, iid)
		if r == nil || r.Refused == nil || r.Refused.Why != StartMode || r.Key() != first.Key() || r.At != first.At {
			t.Fatalf("%+v", r)
		}
		marks[r.Refused.Mark()] = true
	}
	if len(marks) != 2 {
		t.Error("two refusals look like one")
	}
	if err := os.Remove(filepath.Join(home, "settings.json")); err != nil {
		t.Fatal(err)
	}
	if ran, waited, _ := start(own); !ran || !waited || LastStart(cell, iid).Refused != nil {
		t.Errorf("it starts again as allowed: %v %v %+v", ran, waited, LastStart(cell, iid))
	}
	// a reason that can't be written down has to be read in the window
	if err := cli.ForgetLastStart(cli.StateHome(), cell, iid); err != nil {
		t.Fatal(err)
	}
	putFile(t, filepath.Join(home, "settings.json"), beginsIn("plan"))
	if ran, waited, _ := start(own); ran || !waited {
		t.Error("nobody learns why", ran, waited)
	}
}

// Ticked when nobody had named a mode. That stays with the record through a refusal and when the conversation isn't known, a
// refusal doesn't write it into a start of the person's, and the tick never looks changed because of any of this.
func TestARefusalLeavesWhatWasAgreed(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	noManaged(t)
	resetCellsStore(t)
	home, cwd := resolvedFolder(t.TempDir()), resolvedFolder(t.TempDir())
	t.Setenv("CLAUDE_CONFIG_DIR", home)
	settings := filepath.Join(home, "settings.json")
	const cell, iid = "agreedcell", "ins_agreed001"
	bin := buildFakeHelper(t)
	writeStoredCellFixture(t, "msh_agreed1", cell, iid, "127.0.0.1:19999", "a4sx_cellkey_agreed_1234567890")
	start := func(args []string) (ran bool, errs string) {
		t.Helper()
		report := filepath.Join(t.TempDir(), "r.json")
		var out, errb bytes.Buffer
		_ = RunWithDeps(args, cli.Streams{Out: &out, Err: &errb}, Deps{ClaudeBin: bin, SkipProxy: true, Cwd: cwd, Stdin: strings.NewReader("\n"), Terminal: func() bool { return true },
			Env: append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+report)})
		_, err := os.Stat(report)
		return err == nil, errb.String()
	}
	if ran, errs := start(lastArgs(cell)); !ran {
		t.Fatal(errs)
	}
	ticked := LastStart(cell, iid).AsTicked()
	itself := StartOf(ticked.Key()).Args(cell, "msh_agreed1", true)[1:]
	if ticked.Mode != ModeUnnamed || !slices.Contains(itself, ModeUnnamed) {
		t.Fatalf("%+v %q", ticked, itself)
	}
	is := func(when, agreed, why string) {
		t.Helper()
		r := LastStart(cell, iid)
		if r == nil || r.Agreed != agreed || (r.Refused == nil) != (why == "") || why != "" && r.Refused.Why != why {
			t.Fatalf("%s: %+v", when, r)
		}
		same := r.AsTicked().Key() == ticked.Key() && r.AsTicked().Differs(ticked) == nil
		if theirs := r.Mode != ModeUnnamed && agreed == ""; same == theirs || StartOf(r.Key()) == nil || !r.Repeatable() {
			t.Errorf("%s: the same as ticked: %v, %+v", when, same, r)
		}
	}
	refused := func(when, text, says string) {
		t.Helper()
		putFile(t, settings, text)
		if ran, errs := start(itself); ran || !strings.Contains(errs, "in the permission mode «default»") || !strings.Contains(errs, says) ||
			strings.Contains(errs, ModeUnnamed) || strings.Contains(errs, TextHoldWindow) {
			t.Errorf("%s: ran %v: %s", when, ran, errs)
		}
	}
	refused("ticked, then a mode", beginsIn("plan"), "«plan»")
	is("ticked, then a mode", "", StartMode)

	putFile(t, settings, beginsIn("default"))
	if ran, errs := start(itself); !ran {
		t.Fatal(errs)
	}
	is("the settings name the normal mode", ModeUnnamed, "")
	refused("then another one", beginsIn("plan"), "«plan»")
	is("then another one", ModeUnnamed, StartMode)
	refused("then a damaged file", "{", "can't read this Claude Code settings file")
	is("then a damaged file", ModeUnnamed, ModeDamaged)
	r := *LastStart(cell, iid)
	r.Chat = ChatUnknown
	if err := saveLastStart(cell, iid, r); err != nil {
		t.Fatal(err)
	}
	is("and the conversation isn't known", ModeUnnamed, ModeDamaged)

	putFile(t, settings, beginsIn("default"))
	if ran, errs := start(lastArgs(cell)); !ran {
		t.Fatal(errs)
	}
	is("started by the person", "", "")
	refused("the person's start, then another mode", beginsIn("plan"), "«plan»")
	is("the person's start, then another mode", "", StartMode)
}

// The settings can change while a4sx waits for the server's token: the second look refuses too, and leaves its reason.
func TestARefusalAfterTheWaitLeavesItsReason(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	noManaged(t)
	resetCellsStore(t)
	home, cwd := resolvedFolder(t.TempDir()), resolvedFolder(t.TempDir())
	t.Setenv("CLAUDE_CONFIG_DIR", home)
	settings, changes := filepath.Join(home, "settings.json"), false
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if changes {
			if err := os.WriteFile(settings, []byte(beginsIn("plan")), 0o600); err != nil {
				t.Error(err)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"token_type": "router", "router_scope": "model", "token": "rtok_minted_valid_1234567890",
			"base_url": srv.URL, "base_urls": []string{srv.URL}, "expires_in": 3600})
	}))
	defer srv.Close()
	const cell, iid = "waitcell", "ins_waits0001"
	bin := buildFakeHelper(t)
	writeStoredCellFixture(t, "msh_waits1", cell, iid, strings.TrimPrefix(srv.URL, "http://"), "a4sx_cellkey_waits_1234567890")
	start := func(args []string) (ran bool, errs string) {
		t.Helper()
		report := filepath.Join(t.TempDir(), "r.json")
		var out, errb bytes.Buffer
		_ = RunWithDeps(args, cli.Streams{Out: &out, Err: &errb}, Deps{ClaudeBin: bin, SkipProxy: true, Cwd: cwd, Stdin: strings.NewReader("\n"), Terminal: func() bool { return true },
			Env: append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+report)})
		_, err := os.Stat(report)
		return err == nil, errb.String()
	}
	if ran, errs := start(slices.DeleteFunc(lastArgs(cell), func(a string) bool { return a == localLoginFlag })); !ran {
		t.Fatal(errs)
	}
	itself := LastStart(cell, iid).Args(cell, "msh_waits1", true)[1:]
	if ran, errs := start(itself); !ran {
		t.Fatal(errs)
	}
	if !ThisLaunchWasLast(cell, "msh_waits1") || !RanClaudeLast(cell, "msh_waits1", iid) {
		t.Error("Claude Code ran there last")
	}
	changes = true
	ran, errs := start(itself)
	if !ThisLaunchWasLast(cell, "msh_waits1") || !RanClaudeLast(cell, "msh_waits1", iid) {
		t.Error("nothing ran since, so that's still known")
	}
	if r := LastStart(cell, iid); ran || strings.Contains(errs, TextHoldWindow) || r.Refused == nil || r.Refused.Why != StartMode {
		t.Errorf("ran %v: %s %+v", ran, errs, r)
	}
	if _, err := os.Stat(settings); err != nil {
		t.Error("the server was never asked", err)
	}
}

// "Open now" with a mode that nobody knows still uses the person's own Claude Code sign-in, as the last start did. Without
// --local-login the same cell would ask the server for a token and work with that one.
func TestAStartWithoutItsModeKeepsTheSignIn(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	noManaged(t)
	resetCellsStore(t)
	home, cwd := resolvedFolder(t.TempDir()), resolvedFolder(t.TempDir())
	t.Setenv("CLAUDE_CONFIG_DIR", home)
	putFile(t, filepath.Join(home, "settings.json"), beginsIn("Plan")) // nobody knows what Claude Code makes of it
	var asked atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"token_type": "router", "router_scope": "model", "token": "rtok_minted_valid_1234567890",
			"base_url": srv.URL, "base_urls": []string{srv.URL}, "expires_in": 3600})
	}))
	defer srv.Close()
	const cell, iid = "owncell", "ins_own00001"
	bin := buildFakeHelper(t)
	writeStoredCellFixture(t, "msh_own1", cell, iid, strings.TrimPrefix(srv.URL, "http://"), "a4sx_cellkey_own_1234567890")
	start := func(args []string) (own bool, tokens int32) {
		t.Helper()
		asked.Store(0)
		report := filepath.Join(t.TempDir(), "r.json")
		var out, errb bytes.Buffer
		_ = RunWithDeps(args, cli.Streams{Out: &out, Err: &errb}, Deps{ClaudeBin: bin, SkipProxy: true, Cwd: cwd,
			Env: append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+report)})
		var rep struct {
			Token  bool   `json:"has_token"`
			Base   string `json:"base_url"`
			Secure string `json:"secure"`
		}
		raw, err := os.ReadFile(report)
		if err != nil || json.Unmarshal(raw, &rep) != nil {
			t.Fatalf("%v %s", err, errb.String())
		}
		return !rep.Token && rep.Base == "" && samePath(rep.Secure, home), asked.Load()
	}
	if own, n := start(lastArgs(cell)); !own || n != 0 {
		t.Fatal("the person's start", own, n)
	}
	r := LastStart(cell, iid)
	if r == nil || r.Mode != ModeUnknown || r.Repeatable() {
		t.Fatalf("%+v", r)
	}
	again := r.ArgsWithoutMode(cell, "msh_own1")[1:]
	if own, n := start(again); !own || n != 0 {
		t.Errorf("opened again: own sign-in %v, %d questions to the server", own, n)
	}
	if own, n := start(slices.DeleteFunc(again, func(a string) bool { return a == "--local-login" })); own || n == 0 {
		t.Errorf("this test sees no difference: %v %d", own, n)
	}
}

// Two stored keys for one cell bring a warning when the cells are read. A start and the words of a refusal survive that.
func TestARefusalWithTwoKeysForOneCell(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	noManaged(t)
	resetCellsStore(t)
	home, cwd := resolvedFolder(t.TempDir()), resolvedFolder(t.TempDir())
	t.Setenv("CLAUDE_CONFIG_DIR", home)
	const cell, iid = "twokeys", "ins_two00001"
	writeStoredCellFixture(t, "msh_two1", cell, iid, "127.0.0.1:19999", "a4sx_cellkey_two_1234567890")
	writeStoredCellFixture(t, "msh_two2", "twokeysb", iid, "127.0.0.1:19999", "a4sx_cellkey_twob_1234567890")
	bin := buildFakeHelper(t)
	start := func(more ...string) (ran bool, errs string) {
		t.Helper()
		report := filepath.Join(t.TempDir(), "r.json")
		var out, errb bytes.Buffer
		_ = RunWithDeps(append(lastArgs(cell), more...), cli.Streams{Out: &out, Err: &errb}, Deps{ClaudeBin: bin, SkipProxy: true, Cwd: cwd,
			Env: append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+report)})
		_, err := os.Stat(report)
		return err == nil, errb.String()
	}
	if l, err := cli.CellsList(cli.Streams{Err: &bytes.Buffer{}}); err != nil || !slices.ContainsFunc(l.Cells, func(c cli.Cell) bool { return c.Duplicate }) {
		t.Fatalf("the test needs two keys for one cell: %+v %v", l, err)
	}
	if ran, errs := start(); !ran {
		t.Error(errs)
	}
	if ran, errs := start(onlyInModeFlag, "plan"); ran || !strings.Contains(errs, "launch --cell "+cell+" --local-login`") {
		t.Errorf("ran %v: %s", ran, errs)
	}
}

// A click on "Open now" never takes a sandbox away without saying so.
func TestOpenNowNeedsTheSandboxItHad(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	noManaged(t)
	resetCellsStore(t)
	const cell, iid = "boxcell", "ins_box00001"
	bin, cwd := buildFakeHelper(t), resolvedFolder(t.TempDir())
	writeStoredCellFixture(t, "msh_box1", cell, iid, "127.0.0.1:19999", "a4sx_cellkey_box_1234567890")
	start := func(args []string) (ran bool, errs string) {
		t.Helper()
		report := filepath.Join(t.TempDir(), "r.json")
		var out, errb bytes.Buffer
		_ = RunWithDeps(args, cli.Streams{Out: &out, Err: &errb}, Deps{ClaudeBin: bin, SkipProxy: true, Cwd: cwd,
			Env: append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+report)})
		_, err := os.Stat(report)
		return err == nil, errb.String()
	}
	if ran, errs := start([]string{"--cell", cell, "--local-login", "--mesh-reduced-isolation"}); !ran {
		t.Fatal(errs)
	}
	r := *LastStart(cell, iid)
	if r.Sandbox {
		t.Fatalf("%+v", r)
	}
	unclear := r
	unclear.Mode, unclear.ModeWhy = ModeUnknown, ModeSettings
	for _, c := range []StartRecord{r, unclear} {
		for _, args := range [][]string{c.Args(cell, "msh_box1", false), c.ArgsWithoutMode(cell, "msh_box1")} {
			if ran, errs := start(args[1:]); !ran {
				t.Errorf("it had none, and is refused: %s", errs)
			}
		}
		c.Sandbox = true // as on another computer
		if err := saveLastStart(cell, iid, c); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{c.Args(cell, "msh_box1", false), c.ArgsWithoutMode(cell, "msh_box1")} {
			ran, errs := start(args[1:])
			if now := LastStart(cell, iid); ran || !strings.Contains(errs, "finds none on this computer now") || now.Refused == nil || now.Refused.Why != StartSandbox {
				t.Errorf("%q ran: %v %s", args, ran, errs)
			}
		}
	}
}

// Windows and a Mac have no sandbox of a4sx's own, so nothing recorded there asks for one.
func TestNoSandboxNoRefusal(t *testing.T) {
	cell := cellNamed("c")
	cell.MeshID = "msh_1"
	for goos, flags := range map[string][]string{"windows": {"--local-login"}, "darwin": {"--local-login", "--mesh-reduced-isolation"}} {
		typed, err := ParseFlagsForOS(append([]string{"--cell", "c"}, flags...), goos)
		if err != nil {
			t.Fatal(err)
		}
		had, _, err := resolvePlatformIsolation(goos, typed, cell)
		if err != nil || had {
			t.Fatalf("%s: %v %v", goos, had, err)
		}
		r := StartRecord{Mode: "default", Flags: repeatable(typed), Sandbox: had}
		for _, args := range [][]string{r.Args("c", "msh_1", false), r.ArgsWithoutMode("c", "msh_1")} {
			o, err := ParseFlagsForOS(args[1:], goos)
			if err != nil {
				t.Fatal(err)
			}
			has, _, err := resolvePlatformIsolation(goos, o, cell)
			if err != nil || startsAsAllowed(o, cell, t.TempDir(), noOverlay, has) != nil {
				t.Errorf("%s: %q is refused: %v", goos, args, err)
			}
		}
	}
}
