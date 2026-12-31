package proxy

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
)

// The file with this computer's blocks when it can't be used, and which addresses belong to one cell: the
// same cases as tests/test_ipc_proxy_block_file.py.

var bA, bB, bC = "I" + strings.Repeat("A", 43), "I" + strings.Repeat("B", 43), "I" + strings.Repeat("C", 43)

func who(aid, name string) Who { return Who{Aid: aid, Name: name} }

type blockRig struct {
	t    *testing.T
	p    *Proxy
	fs   *FlowSource
	path string
	now  float64
}

// asSecond: the file of a rig is the second rules file of its proxy (TestTheSameForTheSecondFile).
var asSecond bool

func newRig(t *testing.T, text string) *blockRig {
	t.Helper()
	r := &blockRig{t: t, p: bareProxy(t), now: 1000}
	r.p.Aid, r.p.Agent = bA, "alice"
	r.path = filepath.Join(t.TempDir(), "flows.json")
	if text != "" {
		r.put(text)
	}
	return r
}

func (r *blockRig) start() *blockRig {
	clock := func() float64 { return r.now }
	if !asSecond {
		r.fs = newFlowSource(r.p, r.path, nil, clock)
		r.p.flows = r.fs
		return r
	}
	ours := filepath.Join(r.t.TempDir(), "ours.json")
	r.p.flows = newFlowSource(r.p, ours, nil, clock)
	r.p.flows.AlsoBlocks(r.path)
	if err := os.WriteFile(ours, []byte(`{"version":1,"rev":1,"flows":[{"from_aid":"`+bA+`","to_aid":"`+bB+`"}]}`), 0o600); err != nil {
		r.t.Fatal(err)
	}
	r.p.flows.poll(true) // our own file changes after the second one was read
	r.fs = r.p.flows.other
	return r
}

func (r *blockRig) put(text string) {
	r.t.Helper()
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), 0o600); err != nil {
		r.t.Fatal(err)
	}
	if err := os.Rename(tmp, r.path); err != nil {
		r.t.Fatal(err)
	}
}

func (r *blockRig) want(what string, out, in bool) {
	r.t.Helper()
	if o, i := r.fs.Denied(who(bA, "alice"), who(bB, "bob")), r.fs.Denied(who(bB, "bob"), who(bA, "alice")); o != out || i != in {
		r.t.Errorf("%s: refused out %v, in %v; want %v, %v", what, o, i, out, in)
	}
}

func denyDoc(from, to, names string) string {
	return fmt.Sprintf(`{"version": 1, "rev": 1, "flows": [], "denies": [{"id": "d-1", "from_aid": "%s", "to_aid": "%s"%s}]}`, from, to, names)
}

func failReads(t *testing.T) *bool {
	fail, real := false, openFlows
	openFlows = func(path string) (*os.File, error) {
		if fail {
			return nil, errors.New("GEHEIMWORT")
		}
		return real(path)
	}
	t.Cleanup(func() { openFlows = real })
	return &fail
}

func TestWhatTheProxyTakesAndWhatItSays(t *testing.T) {
	raw, err := os.ReadFile("../../../tests/fixtures/flows_file_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []struct{ Name, Hex, State, Why string }
	if err := json.Unmarshal(raw, &vs); err != nil || len(vs) < 15 {
		t.Fatal(len(vs), err)
	}
	for _, v := range vs {
		b, _ := hex.DecodeString(v.Hex)
		r := newRig(t, "")
		r.put(string(b))
		r.start()
		if r.fs.State != v.State || r.fs.why != v.Why {
			t.Errorf("%s: %s, %q; want %s, %q", v.Name, r.fs.State, r.fs.why, v.State, v.Why)
		}
		if r.fs.Denied(who(bC, "carol"), who(bA, "alice")) != (v.State != "ok") {
			t.Errorf("%s: another pair", v.Name)
		}
		if n, _ := r.fs.Notes(); strings.Contains(strings.Join(n, ""), "GEHEIMWORT") {
			t.Errorf("%s: a word of the file in %q", v.Name, n)
		}
	}
}

func TestNoFileMeansNoBlocks(t *testing.T) {
	r := newRig(t, "").start()
	r.want("no file", false, false)
	if n, _ := r.fs.Notes(); len(n) != 0 || r.fs.NotSent() != "" {
		t.Error(n)
	}
}

func TestADamagedFileThatIsRepairedWorksAgain(t *testing.T) {
	r := newRig(t, denyDoc(bA, bB, "")).start()
	r.want("a deny", true, false)
	r.put("{")
	r.fs.Poll(false)
	r.want("damaged", true, true)
	want := fmt.Sprintf(BlocksClosedText, r.path, fmt.Sprintf(BlocksWhyJSON, 1))
	if n, _ := r.fs.Notes(); len(n) != 1 || n[0] != want || !strings.HasPrefix(r.fs.NotSent(), "Not sent: ") {
		t.Errorf("%q, %q", n, r.fs.NotSent())
	}
	r.put(denyDoc(bA, bB, ""))
	r.fs.Poll(false)
	r.want("repaired", true, false)
	if n, _ := r.fs.Notes(); len(n) != 0 {
		t.Error(n)
	}
}

func TestAReadErrorKeepsTheLastListForAMinute(t *testing.T) {
	fail := failReads(t)
	r := newRig(t, denyDoc(bA, bB, "")).start()
	*fail = true
	r.now += FlowFullS
	r.fs.Poll(false)
	for i := 0; i < 59; i++ {
		r.now++
		r.fs.Poll(false)
	}
	r.want("59 s", true, false)
	r.now += 2
	r.fs.Poll(false)
	r.want("61 s", true, true)
	*fail = false
	r.now++
	r.fs.Poll(false)
	r.want("read again", true, false)
	*fail = true
	r = newRig(t, denyDoc(bA, bB, "")).start()
	r.want("at the start", true, true)
	*fail = false
	r.now++
	r.fs.Poll(false)
	r.want("read later", true, false)
}

func TestAFileThatDisappears(t *testing.T) {
	r := newRig(t, denyDoc(bA, bB, "")).start()
	os.Remove(r.path)
	r.fs.Poll(false)
	r.now += 2
	r.fs.Poll(false)
	r.want("2 s", true, false)
	r.put(denyDoc(bA, bB, ""))
	r.now += 10
	r.fs.Poll(false)
	r.want("back", true, false)
	if n, _ := r.fs.Notes(); len(n) != 0 {
		t.Error(n)
	}
	for _, damaged := range []bool{false, true} {
		if damaged {
			r.put("{")
			r.fs.Poll(false)
		}
		os.Remove(r.path)
		r.fs.Poll(false)
		r.now += 4.9
		r.fs.Poll(false)
		r.want("4.9 s", true, damaged)
		r.now += 0.2
		r.fs.Poll(false)
		r.want("5.1 s", false, false)
		if n, _ := r.fs.Notes(); len(n) != 1 || n[0] != fmt.Sprintf(BlocksGoneText, r.path) {
			t.Error(n)
		}
		r.put(denyDoc(bA, bB, ""))
		r.fs.Poll(false)
	}
	os.Remove(r.path)
	r.fs.Poll(false)
	r.now += 2
	r.put("nonsense")
	r.fs.Poll(false)
	r.want("back, but damaged", true, true)
}

func (r *blockRig) computer() string {
	root := r.t.TempDir()
	r.p.localMode, r.p.State = true, filepath.Join(root, "agents", "alice", "state")
	if err := os.MkdirAll(r.p.State, 0o700); err != nil {
		r.t.Fatal(err)
	}
	r.p.conf = map[string]any{"mesh": map[string]any{"key_root": filepath.Join(root, "keys")}}
	return root
}

// cell writes a cell's folders as the launcher and the proxy do, and gives its mesh aid ("" without a mesh).
func cell(t *testing.T, root, name, aid, meshID string) string {
	t.Helper()
	d := filepath.Join(root, "agents", name)
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "identity.json"), []byte(`{"v": 1, "aid": "`+aid+`"}`), 0o664); err != nil {
		t.Fatal(err)
	}
	if meshID == "" {
		return ""
	}
	k := filepath.Join(root, "keys", name, "mesh", meshID)
	if err := os.MkdirAll(k, 0o700); err != nil {
		t.Fatal(err)
	}
	id, err := mesh.LoadOrCreateIdentity(k)
	if err != nil {
		t.Fatal(err)
	}
	return id.Aid
}

func TestADenyMeansTheCellWhateverAddressItNames(t *testing.T) {
	r := newRig(t, "")
	root := r.computer()
	mine := []string{bA, cell(t, root, "alice", bA, "msh_1"), cell(t, root, "alice", bA, "msh_2")}
	bobs := []string{bB, cell(t, root, "bob", bB, "msh_1"), cell(t, root, "bob", bB, "msh_2")}
	r.p.mesh = &mesh.Mode{Ident: &mesh.Identity{Aid: mine[1]}}
	for i := range mine {
		r.put(denyDoc(mine[i], bobs[i], ""))
		r.start()
		for _, me := range mine[:2] {
			for _, bob := range bobs[:2] {
				if !r.fs.Denied(who(me, "alice"), who(bob, "bob")) || r.fs.Denied(who(bob, "bob"), who(me, "alice")) {
					t.Errorf("entry %d: %.5s -> %.5s", i, me, bob)
				}
			}
			if r.fs.Denied(who(me, "alice"), who(bC, "bob")) {
				t.Error("somebody else's cell of that name")
			}
		}
	}
	r.p.mesh = nil
	cell(t, root, "dora", bC, "")
	r.put(denyDoc(bA, bC, ""))
	r.start()
	if later := cell(t, root, "dora", bC, "msh_1"); !r.fs.Denied(who(bA, "alice"), who(later, "dora")) {
		t.Error("a neighbour that joined the mesh later")
	}
}

func TestANeighbourWhoseFilesAreDamaged(t *testing.T) {
	for _, broken := range []string{"identity", "cert"} {
		r := newRig(t, denyDoc(bA, bB, `, "from_name": "alice", "to_name": "bob"`))
		root := r.computer()
		m := cell(t, root, "bob", bB, "msh_1")
		f := filepath.Join(root, "agents", "bob", "identity.json")
		if broken == "cert" {
			f = filepath.Join(root, "keys", "bob", "mesh", "msh_1", "cert.der")
		}
		good, _ := os.ReadFile(f)
		os.WriteFile(f, []byte("GEHEIMWORT"), 0o600)
		mode := &mesh.Mode{Host: r.p, MeshID: "msh_1", Ident: &mesh.Identity{Aid: bA}}
		setMode(mode, "peers", map[string]*mesh.PeerRecord{"ins_1": {MeshID: "msh_1", InstanceID: "ins_1", Aid: m, Name: "bob", Own: true},
			"ins_2": {MeshID: "msh_1", InstanceID: "ins_2", Aid: bC, Name: "bob"}})
		r.p.mesh = mode
		r.p.meshAids[m], r.p.meshAids[bC] = true, true
		r.start()
		if !r.fs.Denied(who(bA, "alice"), who(m, "bob")) || !r.fs.Denied(who(bA, "alice"), Who{Aid: m, NoName: true}) {
			t.Errorf("%s: the neighbour gets through", broken)
		}
		if r.fs.Denied(who(bA, "alice"), who(bC, "bob")) || r.fs.Denied(who(m, "bob"), who(bA, "alice")) {
			t.Errorf("%s: refused too much", broken)
		}
		if n, _ := r.fs.Notes(); len(n) != 1 || !strings.Contains(n[0], f) || strings.Contains(n[0], "GEHEIMWORT") {
			t.Errorf("%s: %q", broken, n)
		}
		os.WriteFile(f, good, 0o600)
		r.now++
		if !r.fs.Denied(who(bA, "alice"), who(m, "bob")) {
			t.Errorf("%s: repaired, and it gets through", broken)
		}
		if n, _ := r.fs.Notes(); len(n) != 0 {
			t.Errorf("%s: repaired, still %q", broken, n)
		}
	}
}

// Whatever address the deny and the link have, and whichever of the neighbour's files can't be used.
func TestAnUnusableNeighbourWhateverAddress(t *testing.T) {
	for _, broken := range []string{"identity", "cert", "both"} {
		for i := range 4 {
			r := newRig(t, "")
			root := r.computer()
			m, other := cell(t, root, "bob", bB, "msh_1"), "I"+strings.Repeat("D", 43)
			if broken != "cert" {
				os.WriteFile(filepath.Join(root, "agents", "bob", "identity.json"), []byte("x"), 0o600)
			}
			if broken != "identity" {
				os.WriteFile(filepath.Join(root, "keys", "bob", "mesh", "msh_1", "cert.der"), []byte("x"), 0o600)
			}
			mode := &mesh.Mode{Host: r.p, MeshID: "msh_1", Ident: &mesh.Identity{Aid: bA}}
			setMode(mode, "peers", map[string]*mesh.PeerRecord{"ins_1": {MeshID: "msh_1", InstanceID: "ins_1", Aid: m, Name: "bob", Own: true},
				"ins_2": {MeshID: "msh_1", InstanceID: "ins_2", Aid: other, Name: "bob"}})
			r.p.mesh = mode
			r.p.meshAids[m], r.p.meshAids[other] = true, true
			r.p.routes[bB] = &Route{Name: "bob"}
			entry, over, names := []string{bB, m}[i%2], []string{bB, m}[i/2], `, "from_name": "alice", "to_name": "bob"`
			r.put(denyDoc(bA, entry, names))
			r.start()
			if !r.fs.Denied(who(bA, "alice"), who(over, "bob")) || !r.fs.Denied(who(bA, "alice"), Who{Aid: over, NoName: true}) {
				t.Errorf("%s, %d: the neighbour gets through", broken, i)
			}
			if r.fs.Denied(who(over, "bob"), who(bA, "alice")) || r.fs.Denied(who(bA, "alice"), who(other, "bob")) ||
				r.fs.Denied(who(bA, "alice"), who(bC, "carol")) {
				t.Errorf("%s, %d: refused too much", broken, i)
			}
			r.put(denyDoc(bA, other, names)) // a deny for the other person's
			r.fs.Poll(true)
			if !r.fs.Denied(who(bA, "alice"), who(other, "bob")) || r.fs.Denied(who(bA, "alice"), who(over, "bob")) {
				t.Errorf("%s, %d: a deny for another person's cell of that name", broken, i)
			}
		}
	}
}

func TestABlockedCellThatComesBackWithANewAddress(t *testing.T) {
	r := newRig(t, denyDoc(bA, bB, "")).start()
	r.p.Agent = "al\nice"
	r.p.RememberAid("ins_1", bB)
	r.p.RememberAid("ins_1", bC)
	if !r.fs.Denied(who(bA, "alice"), who(bC, "bo\u202eb\nx")) || !r.fs.Denied(who(bA, "alice"), who(bC, "bo\u202eb\nx")) {
		t.Fatal("it gets through")
	}
	if n, _ := r.fs.Notes(); len(n) != 1 || n[0] != fmt.Sprintf(BlocksMovedText, "bo b x", "al ice") {
		t.Errorf("%q", n)
	}
}

func TestABlockedNeighbourThatMovesToAnotherComputer(t *testing.T) {
	for i := range 4 {
		r := newRig(t, "")
		root := r.computer()
		m := cell(t, root, "bob", bB, "msh_1")
		alice, from, to := who(bA, "alice"), bA, []string{bB, m}[i%2]
		s, d := alice, who(bC, "bob")
		if i > 1 {
			from, to, s, d = to, from, d, s
		}
		r.put(denyDoc(from, to, ""))
		r.start()
		r.p.RememberAid("ins_1", m)
		r.p.RememberAid("ins_1", bC) // the same cell, with the key it has on the other computer
		if !r.fs.Denied(s, d) || r.fs.Denied(d, s) {
			t.Errorf("%d: a neighbour that moved", i)
		}
		if n, _ := r.fs.Notes(); len(n) != 1 || n[0] != fmt.Sprintf(BlocksMovedText, "bob", "alice") {
			t.Errorf("%d: %q", i, n)
		}
		os.RemoveAll(filepath.Join(root, "agents", "bob")) // the old folders go, and it moves again
		os.RemoveAll(filepath.Join(root, "keys", "bob"))
		r.now += FlowFullS + 1
		third := "I" + strings.Repeat("E", 43)
		r.p.RememberAid("ins_1", third)
		s, d = alice, who(third, "bob")
		if i > 1 {
			s, d = d, s
		}
		if !r.fs.Denied(s, d) || r.fs.Denied(d, s) {
			t.Errorf("%d: a neighbour that moved twice", i)
		}
		other := "I" + strings.Repeat("D", 43)
		r.p.RememberAid("ins_2", other)
		if r.fs.Denied(alice, who(other, "bob")) || r.fs.Denied(who(other, "bob"), alice) {
			t.Errorf("%d: somebody else's cell", i)
		}
	}
}

func TestAChangeAnotherPollTookStillUpdatesTheRows(t *testing.T) {
	r := newRig(t, "").start()
	was := r.fs.Rev()
	r.put(denyDoc(bA, bB, ""))
	if !r.fs.Poll(false) || r.fs.Poll(false) || r.fs.Rev() == was {
		t.Error("the change is lost")
	}
}

// samePerson and peerLabel need the proxy's lock, and checkFlows may ask Denied while another thread does.
func TestTwoThreadsAskAboutADamagedNeighbour(t *testing.T) {
	r := newRig(t, denyDoc(bA, bB, `, "from_name": "alice", "to_name": "bob"`))
	root := r.computer()
	m := cell(t, root, "bob", bB, "msh_1")
	os.WriteFile(filepath.Join(root, "agents", "bob", "identity.json"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(root, "keys", "bob", "mesh", "msh_1", "cert.der"), []byte("x"), 0o600)
	mode := &mesh.Mode{Host: r.p, MeshID: "msh_1", Ident: &mesh.Identity{Aid: bA}}
	setMode(mode, "peers", map[string]*mesh.PeerRecord{"ins_1": {MeshID: "msh_1", InstanceID: "ins_1", Aid: m, Name: "bob", Own: true}})
	r.p.mesh = mode
	r.start()
	done := make(chan bool, 4)
	for range 4 {
		go func() {
			ok := true
			for range 200 {
				ok = ok && r.fs.Denied(who(bA, "alice"), Who{Aid: m, NoName: true})
				r.fs.Notes()
			}
			done <- ok
		}()
	}
	for range 4 {
		select {
		case ok := <-done:
			if !ok {
				t.Error("the neighbour gets through")
			}
		case <-time.After(20 * time.Second):
			t.Fatal("stuck")
		}
	}
}

func TestCellsElsewhereDontMakeItReadTheFoldersAgainAndAgain(t *testing.T) {
	for _, seen := range []bool{true, false} {
		r := newRig(t, denyDoc(bA, bB, ""))
		root := r.computer()
		cell(t, root, "bob", bB, "msh_1")
		r.start()
		aid := func(i int) string { return fmt.Sprintf("I%043d", i) }
		for i := 0; seen && i < 40; i++ {
			r.fs.book.Remember(fmt.Sprintf("ins_%d", i), aid(i))
		}
		for round := range 5 {
			before, most := r.fs.book.scans, 0
			if round == 0 {
				most = 41
				if seen {
					most = 1
				}
			}
			for i := range 40 {
				if r.fs.Denied(who(bA, "alice"), who(aid(i), "x")) {
					t.Fatal("refused too much")
				}
			}
			if n := r.fs.book.scans - before; n > most {
				t.Errorf("seen %v, round %d: %d scans", seen, round, n)
			}
		}
		if later := cell(t, root, "bob", bB, "msh_2"); !r.fs.Denied(who(bA, "alice"), who(later, "bob")) {
			t.Error("a new address of the neighbour isn't seen at once")
		}
	}
}

func TestABlockedCellThatMovesToThisComputer(t *testing.T) {
	r := newRig(t, "")
	root := r.computer()
	r.put(denyDoc(bA, bC, ""))
	r.start()
	r.p.RememberAid("ins_1", bC)
	m := cell(t, root, "bob", bB, "msh_1")
	r.p.RememberAid("ins_1", m)
	if !r.fs.Denied(who(bA, "alice"), who(m, "bob")) || !r.fs.Denied(who(bA, "alice"), who(bB, "bob")) {
		t.Error("it gets through")
	}
	if r.fs.Denied(who(bA, "alice"), who("I"+strings.Repeat("D", 43), "bob")) {
		t.Error("somebody else's cell")
	}
}

func TestABlockedCellThatMovesVeryOften(t *testing.T) {
	for _, byLocal := range []bool{false, true} {
		r := newRig(t, "")
		first := cell(t, r.computer(), "bob", bB, "msh_1")
		r.put(denyDoc(bA, map[bool]string{false: first, true: bB}[byLocal], ""))
		r.start()
		r.p.RememberAid("ins_1", first)
		for i := range 20 {
			aid := fmt.Sprintf("I%043d", i)
			r.p.RememberAid("ins_1", aid)
			if !r.fs.Denied(who(bA, "alice"), who(aid, "bob")) {
				t.Errorf("by local %v: address %d gets through", byLocal, i)
			}
		}
		if have := r.fs.book.seen["ins_1"]; len(have) != bookSeenAids || have[0] != first {
			t.Error(have)
		}
	}
}

func TestABlockedCellThatMovesOftenWhileTheFileIsDamaged(t *testing.T) {
	r := newRig(t, denyDoc(bA, bB, "")).start()
	r.p.RememberAid("ins_1", bB)
	r.put("{")
	r.fs.Poll(false)
	last := ""
	for i := range 20 {
		last = fmt.Sprintf("I%043d", i)
		r.p.RememberAid("ins_1", last)
	}
	r.put(denyDoc(bA, bB, ""))
	r.fs.Poll(false)
	if !r.fs.Denied(who(bA, "alice"), who(last, "bob")) || r.fs.Denied(who(bA, "alice"), who(bC, "bob")) {
		t.Error("the block is lost, or refuses somebody else")
	}
}

func TestManyCellsNeverPushOutABlockedOne(t *testing.T) {
	r := newRig(t, denyDoc(bA, bB, "")).start()
	r.p.RememberAid("ins_x", bB)
	for i := range bookSeenMax + 5 {
		r.p.RememberAid(fmt.Sprintf("ins_%d", i), fmt.Sprintf("I%043d", i))
	}
	r.p.RememberAid("ins_x", bC)
	if n := len(r.fs.book.seen); !r.fs.Denied(who(bA, "alice"), who(bC, "bob")) || n != bookSeenMax || len(r.fs.book.seenOrder) != n {
		t.Error("it gets through, or", n)
	}
}

// bob becomes robert, and a new bob comes: a block of the new one isn't one of robert.
func TestANameThatAnotherCellGets(t *testing.T) {
	r := newRig(t, denyDoc(bA, bC, ""))
	root := r.computer()
	old := cell(t, root, "bob", bB, "msh_1")
	r.start()
	alice := who(bA, "alice")
	if r.fs.Denied(alice, who(old, "bob")) {
		t.Error("the old bob")
	}
	for _, d := range []string{"agents", "keys"} {
		if err := os.Rename(filepath.Join(root, d, "bob"), filepath.Join(root, d, "robert")); err != nil {
			t.Fatal(err)
		}
	}
	nw := cell(t, root, "bob", bC, "msh_1")
	r.now += FlowFullS + 1
	if r.fs.Denied(alice, who(old, "robert")) || r.fs.Denied(alice, who(bB, "robert")) {
		t.Error("robert is refused")
	}
	if !r.fs.Denied(alice, who(nw, "bob")) || !r.fs.Denied(alice, who(bC, "bob")) {
		t.Error("the new bob gets through")
	}
}

func (r *blockRig) later() { r.now += FlowFullS + 1 }

func (r *blockRig) refused(aids ...string) (n int) {
	for _, a := range aids {
		if r.fs.Denied(who(bA, "alice"), who(a, "x")) {
			n++
		}
	}
	return n
}

func renameCell(t *testing.T, root, from, to string) {
	t.Helper()
	for _, d := range []string{"agents", "keys"} {
		if err := os.Rename(filepath.Join(root, d, from), filepath.Join(root, d, to)); err != nil {
			t.Fatal(err)
		}
	}
}

// The block names bob's mesh address; he gets a new key (and a new instance id), becomes robert, and a new bob comes.
func TestABlockedCellWithANewKeyThatIsRenamed(t *testing.T) {
	r := newRig(t, "")
	root := r.computer()
	first := cell(t, root, "bob", bB, "msh_1")
	r.put(denyDoc(bA, first, ""))
	if r.start(); r.refused(first) != 1 {
		t.Fatal("the block")
	}
	if err := os.RemoveAll(filepath.Join(root, "keys", "bob")); err != nil {
		t.Fatal(err)
	}
	second := cell(t, root, "bob", bB, "msh_1")
	r.later()
	if second == first || r.refused(first, second, bB) != 3 {
		t.Fatal("before the new name")
	}
	renameCell(t, root, "bob", "robert")
	nw := cell(t, root, "bob", bC, "msh_1")
	for range 2 {
		r.later()
		if r.refused(first, second, bB) != 3 || r.refused(nw, bC) != 0 {
			t.Error("robert gets through, or the new bob doesn't")
		}
	}
	bD := "I" + strings.Repeat("D", 43)
	renameCell(t, root, "robert", "rob") // and once more, with another robert
	other := cell(t, root, "robert", bD, "msh_1")
	r.later()
	if r.refused(first, second, bB) != 3 || r.refused(nw, bC, other, bD) != 0 {
		t.Error("the second new name")
	}
}

func TestABlockedCellThatLeavesAMeshAndGetsANewIdentity(t *testing.T) {
	r := newRig(t, "")
	root := r.computer()
	first, second := cell(t, root, "bob", bB, "msh_1"), cell(t, root, "bob", bB, "msh_2")
	r.put(denyDoc(bA, first, ""))
	if r.start(); r.refused(second) != 1 {
		t.Fatal("the block")
	}
	if err := os.RemoveAll(filepath.Join(root, "keys", "bob", "mesh", "msh_1")); err != nil {
		t.Fatal(err)
	}
	cell(t, root, "bob", bC, "")
	r.later()
	if r.refused(first, second, bB, bC) != 4 {
		t.Error("it gets through")
	}
}

func TestManyIDsWithTheSameBlockedAddressHaveAnUpperLimit(t *testing.T) {
	r := newRig(t, denyDoc(bA, bB, "")).start()
	last := ""
	for i := range bookSeenMax + 50 {
		last = fmt.Sprintf("ins_%d", i)
		r.p.RememberAid(last, bB)
	}
	if n := len(r.fs.book.seen); n != bookSeenMax || len(r.fs.book.seenOrder) != n {
		t.Error(n)
	}
	r.p.RememberAid(last, bC)
	if r.refused(bC) != 1 {
		t.Error("it gets through")
	}
}
