package proxy

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func TestPurgeMCPInboxAndPurgeAllMCPInboxes(t *testing.T) {
	stateDir := t.TempDir()
	inboxDir := MCPInboxDir(stateDir)
	const id1 = "ins_PurgeCell01"
	const id2 = "ins_PurgeCell02"

	box1, err := NewMCPInbox(inboxDir, id1)
	if err != nil {
		t.Fatalf("NewMCPInbox 1: %v", err)
	}
	if err := box1.Append(MCPInboxMessage{MsgID: "m1", From: "peer1", Body: "hello"}); err != nil {
		t.Fatalf("Append 1: %v", err)
	}
	box2, err := NewMCPInbox(inboxDir, id2)
	if err != nil {
		t.Fatalf("NewMCPInbox 2: %v", err)
	}
	if err := box2.Append(MCPInboxMessage{MsgID: "m2", From: "peer2", Body: "world"}); err != nil {
		t.Fatalf("Append 2: %v", err)
	}

	// Seed leftover .tmp files for both cells (F1).
	tmp1 := box1.Path() + ".deadbeef01234567.tmp"
	tmp2 := box2.Path() + ".cafebabe89abcdef.tmp"
	if err := os.WriteFile(tmp1, []byte("partial1"), 0o600); err != nil {
		t.Fatalf("write tmp1: %v", err)
	}
	if err := os.WriteFile(tmp2, []byte("partial2"), 0o600); err != nil {
		t.Fatalf("write tmp2: %v", err)
	}

	// Purge single cell inbox (cell forget) removes both .json and leftover .tmp for id1 only.
	if err := PurgeMCPInbox(stateDir, id1); err != nil {
		t.Fatalf("PurgeMCPInbox(%s): %v", id1, err)
	}
	if _, err := os.Lstat(box1.Path()); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be deleted, stat err=%v", box1.Path(), err)
	}
	if _, err := os.Lstat(tmp1); !os.IsNotExist(err) {
		t.Fatalf("expected leftover tmp %s to be deleted, stat err=%v", tmp1, err)
	}
	if _, err := os.Lstat(box2.Path()); err != nil {
		t.Fatalf("expected %s to remain, stat err=%v", box2.Path(), err)
	}
	if _, err := os.Lstat(tmp2); err != nil {
		t.Fatalf("expected %s to remain, stat err=%v", tmp2, err)
	}

	// Idempotent when already deleted.
	if err := PurgeMCPInbox(stateDir, id1); err != nil {
		t.Fatalf("second PurgeMCPInbox(%s): %v", id1, err)
	}

	// Purge all remaining inboxes (uninstall) removes id2 .json and leftover .tmp too.
	if err := PurgeAllMCPInboxes(stateDir); err != nil {
		t.Fatalf("PurgeAllMCPInboxes: %v", err)
	}
	if _, err := os.Lstat(box2.Path()); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be deleted, stat err=%v", box2.Path(), err)
	}
	if _, err := os.Lstat(tmp2); !os.IsNotExist(err) {
		t.Fatalf("expected leftover tmp %s to be deleted, stat err=%v", tmp2, err)
	}
	if _, err := os.Lstat(filepath.Join(stateDir, "a4sx", "inbox")); !os.IsNotExist(err) {
		t.Fatalf("expected empty inbox dir removed, stat err=%v", err)
	}
}

func TestMeshCapabilitiesAdvertisesMCPAttach(t *testing.T) {
	caps := MeshCapabilities()
	if v, ok := caps.Get("mcp_attach"); !ok || v != true {
		t.Fatalf("MeshCapabilities missing mcp_attach=true: %v", caps)
	}
}

// A deployed cell's kept messages (cli/ipc_proxy.py KeptMessages) lie at the same place, with .bad and .lock.
func TestPurgeTakesWhatLiesNextToAKeptStore(t *testing.T) {
	all := []string{".json", ".json.bad", ".json.lock", ".json.0123456789abcdef.tmp"}
	const id1, id2 = "ins_Kept01", "ins_Kept02"
	mk := func(t *testing.T, exts ...string) (string, string) {
		stateDir := t.TempDir()
		dir := MCPInboxDir(stateDir)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, x := range exts {
			for _, id := range []string{id1, id2} {
				if err := os.WriteFile(filepath.Join(dir, id+x), []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		return stateDir, dir
	}
	stateDir, dir := mk(t, all...)
	if err := PurgeMCPInbox(stateDir, id1); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != len(all) || ents[0].Name() != id2+".json" {
		t.Fatalf("after one cell: %v", ents)
	}
	if err := PurgeAllMCPInboxes(stateDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatalf("the empty folder is still there: %v", err)
	}
	for _, x := range all[1:3] { // each without the .json it belongs to
		stateDir, dir := mk(t, x)
		if err := PurgeAllMCPInboxes(stateDir); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(dir); !os.IsNotExist(err) {
			t.Fatalf("%s alone is still there: %v", x, err)
		}
	}
}

func TestPurgeLeavesAStoreThatAProxyStillHas(t *testing.T) {
	was := mcpInboxLockWait
	mcpInboxLockWait = 100 * time.Millisecond
	defer func() { mcpInboxLockWait = was }()
	stateDir := t.TempDir()
	dir := MCPInboxDir(stateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	const id = "ins_Held01"
	for _, x := range []string{".json", ".json.bad", ".json.lock", ".json.0123456789abcdef.tmp"} {
		if err := os.WriteFile(filepath.Join(dir, id+x), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.OpenFile(filepath.Join(dir, id+".json.lock"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := pf.LockNB(f.Fd()); err != nil {
		t.Fatal(err)
	}
	for _, purge := range []func() error{
		func() error { return PurgeMCPInbox(stateDir, id) },
		func() error { return PurgeAllMCPInboxes(stateDir) },
	} {
		if err := purge(); !errors.Is(err, ErrMCPInboxInUse) {
			t.Fatalf("got %v", err)
		}
		if ents, _ := os.ReadDir(dir); len(ents) != 4 {
			t.Fatalf("something went: %v", ents)
		}
	}
	f.Close()
	if err := PurgeMCPInbox(stateDir, id); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("left: %v", ents)
	}
}

func TestPurgeCountsTheKeptMessages(t *testing.T) {
	const id = "ins_Count01"
	for _, c := range []struct {
		name, json string
		lock, bad  bool
		want       PurgedInbox
	}{
		{"kept", `{"v":1,"messages":[{},{},{}],"ids":[]}`, true, false, PurgedInbox{Messages: 3}},
		{"kept, one put aside", `{"v":1,"messages":[{}],"ids":[]}`, true, true, PurgedInbox{Messages: 1, More: true}},
		{"broken", `{`, true, false, PurgedInbox{More: true}},
		{"no messages in it", `{"v":1,"ids":[]}`, true, false, PurgedInbox{More: true}},
		{"broken, an attached session's", `{`, false, false, PurgedInbox{}},
		{"an attached session's", `{"v":1,"messages":[{"read":true},{"read":false},{}]}`, false, false, PurgedInbox{Unread: 2}},
		{"nothing", "", false, false, PurgedInbox{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			stateDir := t.TempDir()
			dir := MCPInboxDir(stateDir)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			for x, on := range map[string]bool{"": c.json != "", ".lock": c.lock, ".bad": c.bad} {
				if !on {
					continue
				}
				if err := os.WriteFile(filepath.Join(dir, id+".json"+x), []byte(c.json), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := PurgeMCPInboxCounted(stateDir, id)
			if err != nil || got != c.want {
				t.Fatalf("got %+v, %v; want %+v", got, err, c.want)
			}
			if ents, _ := os.ReadDir(dir); len(ents) != 0 {
				t.Fatalf("left: %v", ents)
			}
		})
	}
}

func TestPurgeNamesTheFileThatStays(t *testing.T) {
	const id = "ins_Stays01"
	for _, c := range []struct {
		ext  string
		lock bool
	}{{".json", true}, {".json.bad", true}, {".json.0123456789abcdef.tmp", true}, {".json", false}} {
		stateDir := t.TempDir()
		stays := filepath.Join(MCPInboxDir(stateDir), id+c.ext)
		if err := os.MkdirAll(stays, 0o700); err != nil { // a folder in the file's place
			t.Fatal(err)
		}
		want := ""
		if c.lock {
			want = stays
			if err := os.WriteFile(filepath.Join(MCPInboxDir(stateDir), id+".json.lock"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := PurgeMCPInboxCounted(stateDir, id); err == nil || got.TextsLeft != want || got.Messages != 0 {
			t.Errorf("%s, lock %v: %+v, %v", c.ext, c.lock, got, err)
		}
	}
}

func TestALockCountsOnlyOnTheFileWithTheName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.lock")
	open := func() *os.File {
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	f := open()
	if !lockHasItsName(f, path) {
		t.Fatal("the file with the name")
	}
	if err := os.Rename(path, path+".old"); err != nil {
		if runtime.GOOS != "windows" {
			t.Fatal(err)
		}
		f.Close()
		t.Skip("Windows keeps the name of a file that is open")
	}
	defer f.Close()
	if lockHasItsName(f, path) {
		t.Fatal("its name is gone")
	}
	defer open().Close()
	if lockHasItsName(f, path) {
		t.Fatal("its name is another file's")
	}
}
