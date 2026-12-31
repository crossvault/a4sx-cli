package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func TestTheProxyKnowsBothRulesFiles(t *testing.T) {
	h := Realpath(t.TempDir())
	for _, k := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(k, h)
	}
	t.Chdir(h)
	at := func(base string) string { return filepath.Join(base, "a4sx", "mesh", "i", "flows.json") }
	if err := os.MkdirAll(filepath.Join(h, ".config", "a4sx"), 0o700); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{"": "", filepath.Join(h, ".config"): "", filepath.Join(h, "else"): at(filepath.Join(h, "else")),
		"rel": at(filepath.Join(h, "rel"))}
	if link := filepath.Join(h, "link"); os.Symlink(filepath.Join(h, ".config"), link) == nil {
		cases[link] = ""
	}
	if runtime.GOOS == "windows" {
		cases[strings.ToUpper(filepath.Join(h, ".config"))] = "" // the rules file isn't there yet
	}
	for xdg, second := range cases {
		t.Setenv("XDG_CONFIG_HOME", xdg)
		ours := filepath.Join(CfgDir(), "mesh", "i", "flows.json")
		if ours != at(filepath.Join(h, ".config")) || OtherFlows("i", ours) != second {
			t.Errorf("%q: %q and %q, want the second one %q", xdg, ours, OtherFlows("i", ours), second)
		}
	}
}

func TestTheOtherFileIsNamed(t *testing.T) {
	block := `{"version":1,"rev":1,"flows":[],"denies":[{"id":"d-1","from_aid":"` + bA + `","to_aid":"` + bB + `"}]}`
	r := newRig(t, block).start()
	second := filepath.Join(t.TempDir(), "second.json")
	put := func(text string) {
		if err := os.WriteFile(second, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("{")
	r.fs.AlsoBlocks(second)
	if got := r.fs.shut(); got != r.fs.other || !strings.Contains(got.NotSent(), second) {
		t.Fatalf("it can't be used: %q", got.NotSent())
	}
	put(block)
	if err := os.Remove(r.path); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		r.now += 10
		r.fs.Poll(false)
	}
	if lines, _ := r.fs.Notes(); r.fs.shut() != r.fs || !strings.Contains(strings.Join(lines, "\n"), "The blocks in "+second+" still hold.") {
		t.Fatalf("ours is gone: %q", lines)
	}
}

func TestTheSameForTheSecondFile(t *testing.T) {
	asSecond = true
	defer func() { asSecond = false }()
	for name, f := range map[string]func(*testing.T){
		"TestWhatTheProxyTakesAndWhatItSays":                      TestWhatTheProxyTakesAndWhatItSays,
		"TestNoFileMeansNoBlocks":                                 TestNoFileMeansNoBlocks,
		"TestADamagedFileThatIsRepairedWorksAgain":                TestADamagedFileThatIsRepairedWorksAgain,
		"TestAReadErrorKeepsTheLastListForAMinute":                TestAReadErrorKeepsTheLastListForAMinute,
		"TestAFileThatDisappears":                                 TestAFileThatDisappears,
		"TestADenyMeansTheCellWhateverAddressItNames":             TestADenyMeansTheCellWhateverAddressItNames,
		"TestANeighbourWhoseFilesAreDamaged":                      TestANeighbourWhoseFilesAreDamaged,
		"TestAnUnusableNeighbourWhateverAddress":                  TestAnUnusableNeighbourWhateverAddress,
		"TestABlockedCellThatComesBackWithANewAddress":            TestABlockedCellThatComesBackWithANewAddress,
		"TestABlockedNeighbourThatMovesToAnotherComputer":         TestABlockedNeighbourThatMovesToAnotherComputer,
		"TestAChangeAnotherPollTookStillUpdatesTheRows":           TestAChangeAnotherPollTookStillUpdatesTheRows,
		"TestTwoThreadsAskAboutADamagedNeighbour":                 TestTwoThreadsAskAboutADamagedNeighbour,
		"TestCellsElsewhereDontMakeItReadTheFoldersAgainAndAgain": TestCellsElsewhereDontMakeItReadTheFoldersAgainAndAgain,
		"TestABlockedCellThatMovesToThisComputer":                 TestABlockedCellThatMovesToThisComputer,
		"TestABlockedCellThatMovesVeryOften":                      TestABlockedCellThatMovesVeryOften,
		"TestABlockedCellThatMovesOftenWhileTheFileIsDamaged":     TestABlockedCellThatMovesOftenWhileTheFileIsDamaged,
		"TestManyCellsNeverPushOutABlockedOne":                    TestManyCellsNeverPushOutABlockedOne,
		"TestANameThatAnotherCellGets":                            TestANameThatAnotherCellGets,
		"TestABlockedCellWithANewKeyThatIsRenamed":                TestABlockedCellWithANewKeyThatIsRenamed,
		"TestABlockedCellThatLeavesAMeshAndGetsANewIdentity":      TestABlockedCellThatLeavesAMeshAndGetsANewIdentity,
		"TestManyIDsWithTheSameBlockedAddressHaveAnUpperLimit":    TestManyIDsWithTheSameBlockedAddressHaveAnUpperLimit,
	} {
		t.Run(name, f)
	}
}

type twoFiles struct {
	*blockRig
	ours, second string
}

func newTwo(t *testing.T) *twoFiles {
	d := Realpath(t.TempDir()) // (macOS: /var is a link)
	r := &twoFiles{newRig(t, ""), filepath.Join(d, "one", "flows.json"), filepath.Join(d, "two", "flows.json")}
	for _, p := range []string{r.ours, r.second} {
		if err := os.Mkdir(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		r.write(p, rulesDoc("", ""))
	}
	return r
}

func rulesDoc(from, to string) string {
	d := ""
	if from != "" {
		d = `{"id":"d-1","from_aid":"` + from + `","to_aid":"` + to + `"}`
	}
	return `{"version":1,"rev":1,"flows":[],"denies":[` + d + `]}`
}

func (r *twoFiles) write(path, text string) {
	r.path = path
	r.put(text)
}

func (r *twoFiles) begin() *FlowSource {
	r.path = r.ours
	r.start()
	r.fs.AlsoBlocks(r.second)
	return r.fs
}

func (r *twoFiles) after(s float64) bool {
	r.now += s
	r.fs.Poll(false)
	return r.fs.Denied(who(bA, "alice"), who(bB, "bob"))
}

func (r *twoFiles) file(which string) string {
	return map[string]string{"ours": r.ours, "second": r.second}[which]
}

func TestAFileThatChangesWhileItIsRead(t *testing.T) {
	real := readAllFlows
	defer func() { readAllFlows = real }()
	for _, which := range []string{"ours", "second"} {
		for _, running := range []bool{false, true} {
			r := newTwo(t)
			p, on := r.file(which), !running
			readAllFlows = func(f *os.File) ([]byte, error) {
				raw, err := real(f)
				if on && f.Name() == p { // written in place, again and again
					w, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
					_, _ = w.WriteString(" ")
					_ = w.Close()
				}
				return raw, err
			}
			fs := r.begin()
			if running {
				if r.after(0) {
					t.Fatal("no block yet")
				}
				on = true
				r.write(p, rulesDoc(bB, bA))
			}
			if !r.after(1.5) || !strings.Contains(fs.shut().NotSent(), BlocksWhyUnreadable) {
				t.Errorf("%s, running %v: %q", which, running, fs.shut().NotSent())
			}
			on = false
			if r.after(1.5) || fs.Denied(who(bB, "bob"), who(bA, "alice")) != running {
				t.Errorf("%s, running %v: after a good reading", which, running)
			}
		}
	}
}

func TestAFileThatIsReplacedOrDisappearsWhileItIsRead(t *testing.T) {
	realRead, realOpen := readAllFlows, openFlows
	defer func() { readAllFlows, openFlows = realRead, realOpen }()
	for _, which := range []string{"ours", "second"} {
		r := newTwo(t)
		p := r.file(which)
		r.begin()
		r.write(p, rulesDoc(bB, bA))
		once := true
		readAllFlows = func(f *os.File) ([]byte, error) {
			raw, err := realRead(f)
			if once && f.Name() == p {
				once = false
				if runtime.GOOS != "windows" {
					r.write(p, rulesDoc(bA, bB))
				} else if err := os.WriteFile(p, []byte(rulesDoc(bA, bB)+" "), 0o600); err != nil { // no rename while it is open
					t.Error(err)
				}
			}
			return raw, err
		}
		if !r.after(1.5) {
			t.Errorf("%s: replaced", which)
		}
		readAllFlows = realRead
		for _, before := range []string{"nothing", "missing", "a block"} {
			r := newTwo(t)
			p, on := r.file(which), before == "nothing"
			openFlows = func(path string) (*os.File, error) {
				if on && path == p {
					_ = os.Remove(p)
				}
				return realOpen(path)
			}
			switch before {
			case "missing":
				_ = os.Remove(p)
			case "a block":
				r.write(p, rulesDoc(bA, bB))
			}
			r.begin()
			if before != "nothing" {
				if r.after(0) != (before == "a block") {
					t.Fatal(which, before)
				}
				r.write(p, rulesDoc(bA, bB)+" ")
				on = true
				r.after(1.5)
			}
			if !r.after(0) {
				t.Errorf("%s, %s before: it may have had a block", which, before)
			}
			on = false
			if !r.after(1.5) || r.after(FlowGoneS+1) {
				t.Errorf("%s, %s before: gone after the wait", which, before)
			}
			openFlows = realOpen
		}
	}
}

func TestTheConfirmationNamesTheVersionInForce(t *testing.T) {
	r := newTwo(t)
	fs, fail := r.begin(), failReads(t)
	sum := func() string {
		raw, _ := os.ReadFile(r.ours)
		h := sha256.Sum256(raw)
		return hex.EncodeToString(h[:])
	}
	said := func(sha, state string) {
		t.Helper()
		o := fs.ReadState()
		if o[1].V != sha || o[2].V != state {
			t.Errorf("%v, want %s %s", o, sha, state)
		}
	}
	good := sum()
	said(good, "ok")
	if o := fs.ReadState(); o[3].V != r.second || o[4].K != "other_state" || o[4].V != "ok" {
		t.Errorf("the second file: %v", o)
	}
	for _, bad := range []string{"{", `{"version":1,"rev":` + strings.Repeat("7", blocksIntDigits+1) + `,"flows":[]}`, rulesDoc(bA+`\n`, bB)} {
		r.write(r.ours, bad)
		r.after(1.5)
		said(sum(), "invalid")
	}
	r.write(r.ours, rulesDoc("", ""))
	r.after(1.5)
	said(good, "ok")
	*fail = true
	r.write(r.ours, rulesDoc(bA, bB))
	if r.after(1.5) {
		t.Error("the list before")
	}
	said(good, "ok")
	*fail = false
	if !r.after(1.5) {
		t.Error("the new one")
	}
	said(sum(), "ok")
}

func TestAWaitingMessageIsAskedAgainstBothFiles(t *testing.T) {
	for _, which := range []string{"ours", "second", "second, damaged"} {
		p, c := pacedCell(t)
		d := connect(t, p, takesAll)
		r := newTwo(t)
		r.p = p
		p.flows = r.begin()
		p.flows.clock, p.flows.other.clock = c.now, c.now
		r.now = c.now()
		mids := backlog(t, p, 0, 2)
		doc := rulesDoc(p.Aid, p.byName["alice"])
		if which == "second, damaged" {
			doc = "{"
		}
		r.write(map[bool]string{true: r.ours, false: r.second}[which == "ours"], doc)
		c.step(FlowFullS + 1)
		p.drainQueue("alice")
		tick(t, p)
		if len(d.came()) != 0 || len(ended(p)) != len(mids) {
			t.Errorf("%s: %q arrived, %q ended", which, d.came(), ended(p))
		}
	}
}

// Never the new file's sum before its rules are in force.
func TestTheConfirmationWaitsForAReadingThatIsntFinished(t *testing.T) {
	fs := newTwo(t).begin()
	got := make(chan pyjson.Obj, 1)
	fs.mu.Lock()
	go func() { got <- fs.ReadState() }()
	select {
	case o := <-got:
		t.Errorf("%v", o)
	case <-time.After(200 * time.Millisecond):
	}
	fs.mu.Unlock()
	select {
	case <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("no answer")
	}
}

func TestTheSecondFileIsPartOfWhatTheProxyTells(t *testing.T) {
	r := newTwo(t)
	fs := r.begin()
	was := fs.Rev()
	r.write(r.second, rulesDoc(bA, bB))
	if fs.other.poll(true); fs.Rev() == was { // another thread took the change
		t.Error("Rev: the change is lost")
	}
	r.write(r.second, "{")
	r.after(1.5)
	if fs.ReadState()[4].V != "invalid" {
		t.Errorf("%v", fs.ReadState())
	}
	p, nid := r.p, "toolu_"+strings.Repeat("a", 24)
	p.senderDir = t.TempDir()
	p.nativeOut.Set("m1", nid)
	p.notifySender("bob", "denied_sender_side", "m1", true, false)
	files, _ := filepath.Glob(filepath.Join(p.senderDir, "*.json"))
	if len(files) != 1 {
		t.Fatalf("no text for the sender: %q", files)
	}
	raw, _ := os.ReadFile(files[0])
	var said any
	if err := json.Unmarshal(raw, &said); err != nil {
		t.Fatal(err)
	}
	if text := fmt.Sprint(said); !strings.Contains(text, "Not sent: ") || !strings.Contains(text, r.second) {
		t.Errorf("the sender hears %s", raw)
	}
	p.noteSock = "/note/sock"
	p.harnessOn.Store(true)
	if p.flowsStateNotice(); p.flowsRetryState+p.flowsBadNt != "invalid" {
		t.Errorf("the state notice: %q, %q", p.flowsRetryState, p.flowsBadNt)
	}
}

func TestAProxyThatEndsTakesItsNoteAlong(t *testing.T) {
	r, d := newTwo(t), t.TempDir()
	reg := NewRegistry(r.p, d, d)
	reg.SayRules(r.begin().ReadState())
	if _, err := os.Stat(reg.rulesPath); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(reg.rulesPath)
	reg.SayRules(r.fs.ReadState())
	if _, err := os.Stat(reg.rulesPath); err != nil {
		t.Fatal("deleted, and it didn't come back")
	}
	reg.Withdraw()
	reg.SayRules(r.fs.ReadState())
	if _, err := os.Stat(reg.rulesPath); err == nil {
		t.Error("it is still there")
	}
}
