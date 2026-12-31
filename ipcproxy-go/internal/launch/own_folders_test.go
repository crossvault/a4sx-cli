package launch

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// personAt gives this test a person whose home folder holds a4sx's and Claude Code's folders, as on a real computer.
func personAt(t *testing.T, home string) {
	t.Helper()
	for k, v := range map[string]string{"HOME": home, "USERPROFILE": home, "XDG_STATE_HOME": filepath.Join(home, ".local", "state"),
		"CLAUDE_CONFIG_DIR": filepath.Join(home, ".claude")} {
		t.Setenv(k, v)
	}
	for _, d := range []string{cli.StateHome(), cli.CfgDir(), filepath.Join(UserClaudeDir(), "projects"), filepath.Join(home, "projects", "x")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

// personHome is a fresh home folder, in the tests' own root.
func personHome(t *testing.T) string {
	t.Helper()
	home, err := os.MkdirTemp(testiso.Root(), "p")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	return resolvedFolder(home)
}

// startIn starts the cell with dir as the current folder, chosen by the person.
func startIn(t *testing.T, bin, name, dir string) (ranIn, errs string) {
	t.Helper()
	t.Chdir(dir)
	report := filepath.Join(t.TempDir(), "r.json")
	var out, errb bytes.Buffer
	rc := RunWithDeps(append(lastArgs(name), "--new-session"), cli.Streams{Out: &out, Err: &errb}, Deps{ClaudeBin: bin, SkipProxy: true,
		Env: append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+report)})
	var rep struct {
		Wd string `json:"wd"`
	}
	raw, _ := os.ReadFile(report)
	_ = json.Unmarshal(raw, &rep)
	if rc != 0 || !samePath(resolvedFolder(rep.Wd), resolvedFolder(dir)) {
		t.Fatalf("rc %d, ran in %q, not %q\n%s", rc, rep.Wd, dir, errb.String())
	}
	return rep.Wd, errb.String()
}

func linkFolder(t *testing.T, at, to string) {
	t.Helper()
	if cli.Win() {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", at, to).CombinedOutput(); err != nil {
			t.Fatalf("no junction: %v %s", err, out)
		}
	} else if err := os.Symlink(to, at); err != nil {
		t.Fatal(err)
	}
}

const (
	saysA4sx   = "holds a4sx's own files, and"
	saysClaude = "holds your Claude Code settings"
	saysBoth   = "holds a4sx's own files and your Claude Code settings"
)

func TestOwnFoldersAt(t *testing.T) {
	home, sep := personHome(t), string(filepath.Separator)
	personAt(t, home)
	claude, keys := UserClaudeDir(), filepath.Join(cli.StateA4sx(), "keys")
	for _, d := range []string{keys, claude + "-notes"} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	linked, linkedHome := filepath.Join(t.TempDir(), "l"), filepath.Join(t.TempDir(), "h")
	linkFolder(t, linked, claude)
	linkFolder(t, linkedHome, home)
	linkedInside := filepath.Join(t.TempDir(), "i")
	linkFolder(t, linkedInside, filepath.Join(claude, "projects"))
	none, a4, cc, both := whose{}, whose{a4sx: true}, whose{claude: true}, whose{a4sx: true, claude: true}
	cases := []struct {
		what, dir string
		in, all   whose
	}{
		{"the home folder", home, none, both},
		{"the home folder, slash at the end", home + sep, none, both},
		{"a link to the home folder", linkedHome, none, both},
		{"the top of the disk", filepath.VolumeName(home) + sep, none, both},
		{"above the state only", cli.StateHome(), none, a4},
		{"the state itself", cli.StateA4sx(), a4, a4},
		{"inside the state", keys, a4, a4},
		{"the settings of a4sx", cli.CfgDir(), a4, a4},
		{"Claude Code's folder", claude, cc, cc},
		{"Claude Code's folder, slash at the end", claude + sep, cc, cc},
		{"inside Claude Code's folder", filepath.Join(claude, "projects"), cc, cc},
		{"inside it through a link", filepath.Join(linked, "projects"), cc, cc},
		{"a link to a folder inside it", linkedInside, cc, cc},
		{"a neighbour with a longer name", claude + "-notes", none, none},
		{"a project folder", filepath.Join(home, "projects", "x"), none, none},
	}
	if cli.Win() {
		cases = append(cases, []struct {
			what, dir string
			in, all   whose
		}{
			{"capital letters, home", strings.ToUpper(home), none, both},
			{"capital letters, inside", strings.ToUpper(filepath.Join(claude, "projects")), cc, cc},
			{"forward slashes", filepath.ToSlash(claude), cc, cc},
			{"another name for home", `\\?\` + home, none, both}, // the names differ, the folder is the same
			{"another name, inside", `\\?\` + filepath.Join(claude, "projects"), cc, cc},
		}...)
	}
	for _, c := range cases {
		if in, all := ownFoldersAt(c.dir); in != c.in || all != c.all {
			t.Errorf("%s (%s): in %+v, all %+v", c.what, c.dir, in, all)
		}
	}
	gone := filepath.Join(home, "gone") // nothing to look at on the disk: the names decide
	if !atOrUnder(filepath.Join(gone, "x"), gone) || atOrUnder(gone+"-x", gone) {
		t.Error("folders that can't be looked at")
	}
}

// The home folder: said once per cell and folder, and again when the note about it is lost or can't be written.
func TestFolderThatHoldsOwnFoldersIsSaidOnce(t *testing.T) {
	bin, home := buildFakeHelper(t), personHome(t)
	personAt(t, home)
	writeStoredCellFixture(t, "msh_own1", "homecell", "ins_home0001", "127.0.0.1:19999", "a4sx_cellkey_home_1234567890")
	writeStoredCellFixture(t, "msh_own1", "nextcell", "ins_home0002", "127.0.0.1:19999", "a4sx_cellkey_home_2234567890")
	said := func(name, dir string, want bool, when string) {
		t.Helper()
		if _, errs := startIn(t, bin, name, dir); strings.Contains(errs, saysBoth) != want {
			t.Fatalf("%s: said %v, want %v\n%s", when, !want, want, errs)
		} else if want && !strings.Contains(errs, projectFolderExample(name)) {
			t.Fatalf("%s: no example\n%s", when, errs)
		}
	}
	said("homecell", home, true, "first start")
	said("homecell", home, false, "second start")
	if cli.Win() {
		said("homecell", strings.ToUpper(home), false, "the same folder in capital letters")
	}
	said("nextcell", home, true, "another cell")
	said("homecell", filepath.Dir(home), true, "another folder")
	said("homecell", home, false, "the first folder again")
	said("homecell", filepath.Join(home, "projects", "x"), false, "a project folder")

	note := filepath.Join(AgentStateDir("homecell"), folderNotesFile)
	if err := os.WriteFile(note, []byte("{\"v\": 1, \"ce"), 0o600); err != nil {
		t.Fatal(err)
	}
	said("homecell", home, true, "the note is broken")
	said("homecell", home, false, "the note is whole again")
	if err := os.Remove(note); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(note, "x"), 0o700); err != nil { // a folder in its place: no reading, no writing
		t.Fatal(err)
	}
	said("homecell", home, true, "no note possible")
	said("homecell", home, true, "still no note possible")
}

// A new cell of the same name doesn't take the old one's note over.
func TestFolderNoteBelongsToTheCell(t *testing.T) {
	home := personHome(t)
	personAt(t, home)
	if err := ensurePrivateStateDir(AgentStateDir("samename")); err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{true, false, true} {
		var b bytes.Buffer
		iid := []string{"ins_same0001", "ins_same0001", "ins_same0002"}[i]
		sayOwnFolders(&b, &cli.Cell{StoredCell: cli.StoredCell{Name: "samename", InstanceID: iid}}, home)
		if strings.Contains(b.String(), saysBoth) != want {
			t.Fatalf("%d: %q", i, b.String())
		}
	}
}

func TestOwnFolderIsSaidAtEveryStart(t *testing.T) {
	bin, home := buildFakeHelper(t), personHome(t)
	personAt(t, home)
	writeStoredCellFixture(t, "msh_own2", "insidecell", "ins_inside01", "127.0.0.1:19999", "a4sx_cellkey_in_1234567890")
	for _, c := range []struct{ dir, says string }{
		{UserClaudeDir(), saysClaude}, {filepath.Join(UserClaudeDir(), "projects"), saysClaude}, {filepath.Join(cli.StateA4sx(), "keys"), saysA4sx}} {
		for range 2 {
			if _, errs := startIn(t, bin, "insidecell", c.dir); strings.Count(errs, c.says) != 1 {
				t.Fatalf("%s: %s", c.dir, errs)
			}
		}
	}
}

// TestLaunchHelper is a start of the cell in a process of its own, which TestHomeFolderConversationIsBackAfterARestart
// can end the way a computer restart does.
func TestLaunchHelper(t *testing.T) {
	home := os.Getenv("LAUNCH_HELPER_HOME")
	if home == "" {
		t.Skip("only as a helper process")
	}
	personAt(t, home)
	t.Chdir(os.Getenv("LAUNCH_HELPER_DIR"))
	if rc := RunWithDeps(lastArgs("backcell"), cli.Streams{Out: os.Stdout, Err: os.Stderr},
		Deps{ClaudeBin: os.Getenv("LAUNCH_HELPER_BIN"), SkipProxy: true, Env: os.Environ()}); rc != 0 {
		t.Fatalf("rc %d", rc)
	}
}

// A cell started in the home folder, then the computer restarts: every process is gone, nothing after Claude Code's end
// ran, and the next start knows only what is on the disk. Started from another folder, the conversation is back.
func TestHomeFolderConversationIsBackAfterARestart(t *testing.T) {
	bin, home := buildFakeHelper(t), personHome(t)
	personAt(t, home)
	iid := "ins_back0001"
	writeStoredCellFixture(t, "msh_own3", "backcell", iid, "127.0.0.1:19999", "a4sx_cellkey_back_1234567890")
	start := func(dir string, env ...string) (*exec.Cmd, *bytes.Buffer) {
		t.Helper()
		cmd, out := exec.Command(os.Args[0], "-test.run=^TestLaunchHelper$", "-test.v"), &bytes.Buffer{}
		cmd.Env = append(append(os.Environ(), "LAUNCH_HELPER_HOME="+home, "LAUNCH_HELPER_DIR="+dir, "LAUNCH_HELPER_BIN="+bin, "FAKE_MODE=harness"), env...)
		cmd.Stdout, cmd.Stderr, cmd.WaitDelay = out, out, 5*time.Second
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd, out
	}

	first, said := start(home, "FAKE_WRITE_SID="+thereSID, "FAKE_CWD="+home, "FAKE_SLEEP_MS=120000")
	var rec *LastSessionRecord
	for end := time.Now().Add(60 * time.Second); rec == nil && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		rec = LoadLastSession("backcell", iid)
	}
	_ = first.Process.Kill()
	running, _ := filepath.Glob(filepath.Join(cli.StateA4sx(), "harness", "backcell", "claude", "sessions", "*.json"))
	for _, f := range running { // the stand-in for Claude Code: on Windows it ended with its launcher already
		if pid, err := strconv.Atoi(strings.TrimSuffix(filepath.Base(f), ".json")); err == nil {
			if p, err := os.FindProcess(pid); err == nil {
				_ = p.Kill()
			}
		}
	}
	_ = first.Wait()
	if rec == nil || rec.SessionID != thereSID || !samePath(rec.Cwd, home) {
		t.Fatalf("not recorded while it ran: %+v\n%s", rec, said)
	}
	if !strings.Contains(said.String(), saysBoth) {
		t.Fatalf("not told at the first start: %s", said)
	}

	here, report := resolvedFolder(t.TempDir()), filepath.Join(t.TempDir(), "r.json")
	second, out := start(here, "FAKE_HARNESS_REPORT="+report)
	if err := second.Wait(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var rep struct {
		Argv []string `json:"argv"`
		Wd   string   `json:"wd"`
	}
	raw, _ := os.ReadFile(report)
	if err := json.Unmarshal(raw, &rep); err != nil || !samePath(resolvedFolder(rep.Wd), home) || !resumes(rep.Argv) {
		t.Fatalf("%v, ran in %q, argv %v\n%s", err, rep.Wd, rep.Argv, out)
	}
	if !strings.Contains(out.String(), "the folder it ran in, not here") || strings.Contains(out.String(), saysBoth) {
		t.Fatalf("told: %s", out)
	}
}

// Brought back into the home folder without a note there: the person is told, as if they had chosen the folder.
func TestGoingBackToTheHomeFolderSaysIt(t *testing.T) {
	home := personHome(t)
	personAt(t, home)
	rc, _, ranIn, argv, errs := startThere(t, "tellcell", home)
	if rc != 0 || !samePath(resolvedFolder(ranIn), home) || !resumes(argv) || strings.Count(errs, saysBoth) != 1 {
		t.Fatalf("rc %d, ran in %q, argv %v\n%s", rc, ranIn, argv, errs)
	}
}

// The way back that the texts print: go to that folder, run exactly that command, and the conversation is there. After
// the refusal of the person's own --resume, and after a start that began a new conversation somewhere else.
func TestThePrintedWayBackBringsTheConversationBack(t *testing.T) {
	last := filepath.Join(cli.StateA4sx(), "keys")
	for _, c := range []struct {
		more    []string
		refused bool
	}{{[]string{"--resume", thereSID}, true}, {nil, false}} {
		t.Run(map[bool]string{true: "refused", false: "new conversation"}[c.refused], func(t *testing.T) {
			rc, _, _, argv, errs := startThere(t, "waycell", last, c.more...)
			if (rc != 0) != c.refused || resumes(argv) {
				t.Fatalf("%v: rc %d, argv %v\n%s", c.more, rc, argv, errs)
			}
			if !c.refused { // the conversation that started here is the cell's last one now
				if err := SaveLastSession("waycell", "ins_there0001", "eeeeeeee-0000-0000-0000-000000000005", t.TempDir()); err != nil {
					t.Fatal(err)
				}
			}
			_, line, found := strings.Cut(errs, "go to that folder and run: ")
			line, _, _ = strings.Cut(line, "\n")
			printed, ok := strings.CutPrefix(strings.TrimSpace(line), cli.Prog+" launch ")
			if !found || !ok {
				t.Fatalf("%v: no command printed:\n%s", c.more, errs)
			}
			bin := buildFakeHelper(t)
			t.Chdir(last)
			report := filepath.Join(t.TempDir(), "r.json")
			var out, errb bytes.Buffer
			// lastArgs only adds what the tests' own sign-in needs
			rc = RunWithDeps(append(strings.Fields(printed), lastArgs("waycell")[2:]...), cli.Streams{Out: &out, Err: &errb}, Deps{
				ClaudeBin: bin, SkipProxy: true, Env: append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+report)})
			var rep struct {
				Argv []string `json:"argv"`
				Wd   string   `json:"wd"`
			}
			raw, _ := os.ReadFile(report)
			_ = json.Unmarshal(raw, &rep)
			if rc != 0 || !samePath(resolvedFolder(rep.Wd), resolvedFolder(last)) || !resumes(rep.Argv) {
				t.Fatalf("%v: %q: rc %d, ran in %q, argv %v\n%s", c.more, printed, rc, rep.Wd, rep.Argv, errb.String())
			}
		})
	}
}
