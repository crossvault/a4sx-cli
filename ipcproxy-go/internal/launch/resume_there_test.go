package launch

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

const thereSID = "dddddddd-0000-0000-0000-000000000004"

// startThere starts the cell in a fresh folder; its last conversation ran in `last` ("" = nothing recorded).
func startThere(t *testing.T, name, last string, more ...string) (rc int, here, ranIn string, argv []string, errs string) {
	t.Helper()
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	resetCellsStore(t)
	bin, iid := buildFakeHelper(t), "ins_there0001"
	writeStoredCellFixture(t, "msh_there1", name, iid, "127.0.0.1:19999", "a4sx_cellkey_there_1234567890")
	here = resolvedFolder(t.TempDir())
	t.Chdir(here)
	proj := filepath.Join(UserClaudeDir(), "projects", "there")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(proj) })
	if last != "" {
		if err := os.WriteFile(filepath.Join(proj, thereSID+".jsonl"), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := SaveLastSession(name, iid, thereSID, last); err != nil {
			t.Fatal(err)
		}
	}
	report := filepath.Join(t.TempDir(), "r.json")
	var out, errb bytes.Buffer
	rc = RunWithDeps(append(lastArgs(name), more...), cli.Streams{Out: &out, Err: &errb}, Deps{ClaudeBin: bin, SkipProxy: true,
		Env: append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+report)})
	var rep struct {
		Argv []string `json:"argv"`
		Wd   string   `json:"wd"`
	}
	raw, _ := os.ReadFile(report)
	_ = json.Unmarshal(raw, &rep)
	return rc, here, rep.Wd, rep.Argv, errb.String()
}

func resumes(argv []string) bool {
	return slices.Contains(argv, "--resume="+thereSID)
}

func TestStartGoesToTheFolderOfTheLastConversation(t *testing.T) {
	last := filepath.Join(resolvedFolder(t.TempDir()), "Müller & Söhne")
	if err := os.Mkdir(last, 0o700); err != nil {
		t.Fatal(err)
	}
	rc, here, ranIn, argv, errs := startThere(t, "therecell", last, "--", "--add-dir", "sub", "--mcp-config=m.json")
	if rc != 0 || !samePath(resolvedFolder(ranIn), last) || !resumes(argv) {
		t.Fatalf("rc %d, ran in %q, argv %v\n%s", rc, ranIn, argv, errs)
	}
	if !strings.Contains(errs, "the folder it ran in, not here") || !strings.Contains(errs, shownFolder(last)) {
		t.Fatalf("not told: %s", errs)
	}
	if !slices.Contains(argv, filepath.Join(here, "sub")) || !slices.Contains(argv, "--mcp-config="+filepath.Join(here, "m.json")) {
		t.Fatalf("relative paths were lost: %v", argv)
	}
}

func TestStartWithTheLastFolderGoneStartsHere(t *testing.T) {
	rc, here, ranIn, argv, errs := startThere(t, "gonecell", filepath.Join(t.TempDir(), "gone"))
	if rc != 0 || !samePath(resolvedFolder(ranIn), here) || resumes(argv) || !strings.Contains(errs, "isn't on this host (any more)") {
		t.Fatalf("rc %d, ran in %q, argv %v\n%s", rc, ranIn, argv, errs)
	}
	if !strings.Contains(errs, "launch --cell gonecell --resume "+thereSID) || !strings.Contains(errs, "restore that folder, go to it and run: ") { // without the id: the conversation that starts here now
		t.Fatalf("the way back names no conversation: %s", errs)
	}
}

func TestNewSessionStaysHere(t *testing.T) {
	rc, here, ranIn, argv, errs := startThere(t, "freshcell", t.TempDir(), "--new-session")
	if rc != 0 || !samePath(resolvedFolder(ranIn), here) || resumes(argv) || strings.Contains(errs, "not here") {
		t.Fatalf("rc %d, ran in %q, argv %v\n%s", rc, ranIn, argv, errs)
	}
}

func TestStartNeverMovesIntoA4sxsOwnFolders(t *testing.T) {
	last := filepath.Join(cli.StateA4sx(), "keys") // the cell's key makes it
	rc, here, ranIn, argv, errs := startThere(t, "owncell", last)
	if rc != 0 || !samePath(resolvedFolder(ranIn), here) || resumes(argv) || !strings.Contains(errs, "which is one of a4sx's own folders") {
		t.Fatalf("rc %d, ran in %q, argv %v\n%s", rc, ranIn, argv, errs)
	}
	// the conversation that starts here now becomes the cell's last one, so the way back has to name the old one
	if !strings.Contains(errs, "launch --cell owncell --resume "+thereSID) || !strings.Contains(errs, shownFolder(last)) {
		t.Fatalf("no way back: %s", errs)
	}
	rc, _, ranIn, argv, errs = startThere(t, "owncell", last, "--resume", thereSID)
	if rc == 0 || ranIn != "" || !strings.Contains(errs, "That conversation ran in "+shownFolder(last)+", which is one of a4sx's own folders") ||
		!strings.Contains(errs, "launch --cell owncell --resume "+thereSID) || strings.Contains(errs, "a new conversation here") {
		t.Fatalf("the person's own --resume: rc %d, ran in %q, argv %v\n%s", rc, ranIn, argv, errs)
	}
	if r := LoadLastSession("owncell", "ins_there0001"); r == nil || r.SessionID != thereSID {
		t.Fatalf("the record changed though nothing started: %+v", r)
	}
}

func TestStartRefusesALinkInTheFoldersPlace(t *testing.T) {
	base := resolvedFolder(t.TempDir())
	last, other := filepath.Join(base, "last"), filepath.Join(base, "other")
	if os.Mkdir(last, 0o700) != nil || os.Mkdir(other, 0o700) != nil {
		t.Fatal("mkdir")
	}
	cell := &cli.Cell{StoredCell: cli.StoredCell{Name: "linkcell", InstanceID: "ins_link00001"}}
	overlay := filepath.Join(t.TempDir(), "ov")
	proj := filepath.Join(overlay, "projects", "p")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, thereSID+".jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveLastSession("linkcell", "ins_link00001", thereSID, last); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(last); err != nil {
		t.Fatal(err)
	}
	if cli.Win() {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", last, other).CombinedOutput(); err != nil {
			t.Skipf("no junction: %s", out)
		}
	} else if err := os.Symlink(other, last); err != nil {
		t.Fatal(err)
	}
	here := t.TempDir()
	t.Chdir(here)
	if m, err := goToLastFolder(&Options{}, cell, overlay, here); err == nil || !strings.Contains(err.Error(), "a link now stands in its place") {
		t.Fatalf("%+v %v", m, err)
	}
	if wd, _ := os.Getwd(); !samePath(resolvedFolder(wd), resolvedFolder(here)) {
		t.Fatalf("moved to %s", wd)
	}
}

// A network share that doesn't answer must not hold the start.
func TestLookAtTheFolderIsBounded(t *testing.T) {
	old := folderLookMax
	folderLookMax = 100 * time.Millisecond
	defer func() { folderLookMax = old }()
	hold := make(chan struct{})
	defer close(hold)
	t0 := time.Now()
	if lookBounded(func() bool { <-hold; return true }) || time.Since(t0) > 3*time.Second {
		t.Fatalf("held for %v", time.Since(t0))
	}
}

func TestExplicitSession(t *testing.T) {
	for _, c := range []struct {
		args   []string
		sid    string
		chosen bool
	}{
		{nil, "", false}, {[]string{"--resume", "abc"}, "abc", true}, {[]string{"--", "--resume", "abc"}, "abc", true},
		{[]string{"--", "-r=abc"}, "abc", true}, {[]string{"--", "--continue"}, "", true}, {[]string{"--", "--verbose"}, "", false},
	} {
		o, err := ParseFlags(append([]string{"--cell", "x"}, c.args...))
		if err != nil {
			t.Fatal(err)
		}
		if sid, chosen := explicitSession(o); sid != c.sid || chosen != c.chosen {
			t.Errorf("%v: %q %v", c.args, sid, chosen)
		}
	}
}

// The app sees by the lock whether a chat runs. A window that only keeps the last words must not look like a chat: then a
// start that ended with an error would count as opened.
func TestAKeptWindowIsNoRunningChat(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	resetCellsStore(t)
	const name = "keptcell"
	writeStoredCellFixture(t, "msh_kept1", name, "ins_kept0001", "127.0.0.1:19999", "a4sx_cellkey_kept_1234567890")
	t.Chdir(t.TempDir())
	ran := make(chan bool, 1)
	go func() {
		for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if on, _ := Running(name); on {
				ran <- true
				return
			}
		}
		ran <- false
	}()
	said := &keptWindow{look: func() (bool, bool) { return Running(name) }}
	rc := RunWithDeps(append([]string{holdWindowFlag}, lastArgs(name)...), cli.Streams{Out: &bytes.Buffer{}, Err: said}, Deps{
		ClaudeBin: buildFakeHelper(t), SkipProxy: true, Stdin: strings.NewReader("\n"), Terminal: func() bool { return true },
		Env: append(os.Environ(), "FAKE_MODE=harness", "FAKE_SLEEP_MS=1000", "FAKE_EXIT=1")})
	if !<-ran {
		t.Error("never seen running")
	}
	if rc != 1 || !said.asked || said.running || !said.known {
		t.Errorf("rc %d, window kept: %v, seen running %v, known %v\n%s", rc, said.asked, said.running, said.known, said.String())
	}
}

// keptWindow looks at the cell at the moment the window waits for Enter.
type keptWindow struct {
	bytes.Buffer
	look                  func() (running, known bool)
	asked, running, known bool
}

func (k *keptWindow) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(TextHoldWindow)) {
		k.asked = true
		k.running, k.known = k.look()
	}
	return k.Buffer.Write(p)
}
