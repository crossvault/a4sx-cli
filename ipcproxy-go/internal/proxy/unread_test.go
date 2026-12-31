package proxy

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// A registry entry or a session record that is there but can't be read just now is neither "missing" nor "broken": it
// isn't remembered (the next look reads again, also when the file didn't change), a linked peer doesn't count as gone
// for it, and it never makes one session look like the only one. Python: tests/test_ipc_proxy_unread.py.

var unreadAid = "I" + strings.Repeat("C", 43)

func unreadProxy(t *testing.T) (*Proxy, string) {
	p := settleProxy(t)
	p.Agent = "me"
	p.links, p.dialing = map[string]*Link{}, map[string]bool{}
	p.byName, p.mirrors = map[string]string{}, map[string]*Mirror{}
	p.rate = map[string]int{"burst": 10, "per_min": 60}
	p.reg = NewRegistry(p, p.State, p.State)
	return p, filepath.Join(p.reg.Path, ProxyIDOf(unreadAid)+".json")
}

func startOf(t *testing.T, pid int) string {
	t.Helper()
	st, err := pf.ProcStart(pid)
	if err != nil {
		t.Skipf("no process start time here: %v", err)
	}
	return st
}

func putDoc(t *testing.T, path string, doc map[string]any) {
	t.Helper()
	b, _ := json.Marshal(doc)
	put(t, path, string(b), time.Now().Add(-10*time.Second), false)
}

func putEntry(t *testing.T, p *Proxy, path string) {
	t.Helper()
	id := ProxyIDOf(unreadAid)
	putDoc(t, path, map[string]any{"v": 1, "proxy_id": id, "aid": unreadAid, "name": "bob", "island": "isl",
		"pid": os.Getpid(), "proc_start": startOf(t, os.Getpid()), "sock": filepath.Join(p.reg.Path, id+".sock")})
}

func putRecord(t *testing.T, p *Proxy, pid int, name string) string {
	t.Helper()
	path, st := filepath.Join(p.sessions, strconv.Itoa(pid)+".json"), startOf(t, pid)
	putDoc(t, path, map[string]any{"pid": pid, "cwd": "/x", "name": name, "procStart": st, "procStartFt": st})
	return path
}

// eachUnreadCase: write puts a good file (settled unless fresh), read says "bob", "" (none) or "unread".
func eachUnreadCase(t *testing.T, f func(t *testing.T, path string, write func(), read func() string)) {
	t.Run("registry", func(t *testing.T) {
		p, path := unreadProxy(t)
		f(t, path, func() { putEntry(t, p, path) }, func() string {
			e, unread := p.reg.Read(ProxyIDOf(unreadAid))
			if unread {
				return "unread"
			}
			if e == nil {
				return ""
			}
			return e.Name
		})
	})
	t.Run("session record", func(t *testing.T) {
		p, _ := unreadProxy(t)
		path := filepath.Join(p.sessions, strconv.Itoa(os.Getpid())+".json")
		f(t, path, func() { putRecord(t, p, os.Getpid(), "bob") }, func() string {
			r, unread := p.readRecord(path)
			if unread {
				return "unread"
			}
			s, _ := r["name"].(string)
			return s
		})
	})
}

func TestAFailedReadIsNotRemembered(t *testing.T) {
	eachUnreadCase(t, func(t *testing.T, path string, write func(), read func() string) {
		write()
		before, _ := os.Stat(path)
		release := holdFile(t, path)
		wantRead(t, read, "unread", "held")
		wantRead(t, read, "unread", "still held")
		release()
		after, _ := os.Stat(path)
		if pf.KeyOf(before) != pf.KeyOf(after) {
			t.Fatal("setup: the file changed")
		}
		wantRead(t, read, "bob", "the same file, readable again")
	})
}

func TestAMissingFileIsMissingNotUnread(t *testing.T) {
	eachUnreadCase(t, func(t *testing.T, path string, write func(), read func() string) {
		wantRead(t, read, "", "never there")
		write()
		wantRead(t, read, "bob", "written")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		wantRead(t, read, "", "removed")
	})
}

// As before: a file that reads fine but is broken counts as none until it changes.
func TestBrokenContentIsNoneUntilTheFileChanges(t *testing.T) {
	for _, bad := range []string{"{", "[]", "{}"} {
		eachUnreadCase(t, func(t *testing.T, path string, write func(), read func() string) {
			put(t, path, bad, time.Now().Add(-10*time.Second), false)
			wantRead(t, read, "", bad)
			write()
			wantRead(t, read, "bob", "repaired")
		})
	}
}

// unreadLink is a linked peer of this computer whose flows still want the link, or not.
func unreadLink(t *testing.T, wanted bool) (*Proxy, string, *Link) {
	p, path := unreadProxy(t)
	p.Aid = "I" + strings.Repeat("Z", 43)
	flows := `{"version":1,"flows":[]}`
	if wanted {
		flows = `{"version":1,"flows":[{"from_aid":"` + unreadAid + `","to_aid":"` + p.Aid + `"}]}`
	}
	fp := filepath.Join(t.TempDir(), "flows.json")
	put(t, fp, flows, time.Now().Add(-10*time.Second), false)
	p.flows = NewFlowSource(p, fp, nil)
	putEntry(t, p, path)
	e, _ := p.reg.Read(ProxyIDOf(unreadAid))
	if e == nil || p.WantLink(unreadAid) != wanted {
		t.Fatalf("setup: entry %v, wanted %v", e, p.WantLink(unreadAid))
	}
	p.reg.cache = map[string]regCache{}
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	l := &Link{p: p, Peer: e.ProxyID, conn: a, Entry: e, unwantedSince: -1, done: make(chan struct{})}
	l.alive.Store(true)
	p.links[e.ProxyID] = l
	return p, path, l
}

func logOf(p *Proxy) string {
	b, _ := os.ReadFile(filepath.Join(p.State, "proxy.log"))
	return string(b)
}

func TestALinkedPeerWhoseEntryCantBeReadKeepsItsLink(t *testing.T) {
	p, path, l := unreadLink(t, true)
	release := holdFile(t, path)
	live := p.reg.Scan()
	p.reconcileLinks(live)
	release()
	if len(live) != 0 || !l.Alive() || strings.Contains(logOf(p), "peer_gone") {
		t.Fatalf("live %v, link alive %v, log %s", live, l.Alive(), logOf(p))
	}
	if err := os.Remove(path); err != nil { // really gone still counts as gone
		t.Fatal(err)
	}
	p.reconcileLinks(p.reg.Scan())
	if l.Alive() || !strings.Contains(logOf(p), "peer_gone") {
		t.Fatal("a removed entry must end the link")
	}
}

func TestALinkedPeerWhoseProcessEndedIsGoneEvenWithAnUnreadableEntry(t *testing.T) {
	p, path, l := unreadLink(t, true)
	e := *l.Entry
	e.ProcStart = "1" // another process has the pid now
	l.Entry = &e
	defer holdFile(t, path)()
	p.reconcileLinks(p.reg.Scan())
	if l.Alive() {
		t.Fatal("the link must end")
	}
}

func TestABlockStillClosesTheLinkWhileTheEntryCantBeRead(t *testing.T) {
	p, path, l := unreadLink(t, false)
	defer holdFile(t, path)()
	p.reconcileLinks(p.reg.Scan())
	if !l.Alive() || l.unwantedSince < 0 {
		t.Fatal("it lingers first")
	}
	l.unwantedSince -= LinkLingerS + 1
	p.reconcileLinks(p.reg.Scan())
	if l.Alive() || !strings.Contains(logOf(p), "link_unneeded") {
		t.Fatal("the link must end")
	}
}

func TestADialerWhoseEntryCantBeReadIsRefused(t *testing.T) {
	p, path, _ := unreadLink(t, true)
	dir, err := os.MkdirTemp("", "u")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "s"), Net: "unix"})
	if err != nil {
		t.Skipf("no unix socket here: %v", err)
	}
	defer ln.Close()
	dial := func() {
		c, err := net.Dial("unix", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = c.Write(helloLine(ProxyIDOf(unreadAid)))
		s, err := ln.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		p.handshake(s, nil)
	}
	release := holdFile(t, path)
	dial()
	release()
	if s := logOf(p); !strings.Contains(s, `"reason": "entry_unread"`) || strings.Contains(s, "not_registered") {
		t.Fatal(s)
	}
	_ = os.Remove(path)
	dial()
	if s := logOf(p); !strings.Contains(s, `"reason": "not_registered"`) {
		t.Fatal(s)
	}
}

// TestUnreadHelperProcess is the second live process of the tests below, not a test.
func TestUnreadHelperProcess(t *testing.T) {
	if os.Getenv("A4SX_UNREAD_CHILD") == "1" {
		_, _ = os.Stdin.Read(make([]byte, 1))
	}
}

func unreadChild(t *testing.T) int {
	t.Helper()
	pid, _ := endingChild(t)
	return pid
}

// endingChild is a second live process; end stops it and waits for its end.
func endingChild(t *testing.T) (pid int, end func()) {
	t.Helper()
	c := exec.Command(os.Args[0], "-test.run=^TestUnreadHelperProcess$")
	c.Env = append(os.Environ(), "A4SX_UNREAD_CHILD=1")
	in, err := c.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	end = func() { in.Close(); _ = c.Wait() }
	t.Cleanup(end)
	return c.Process.Pid, end
}

func pidOf(r map[string]any) int { n, _ := recPid(r); return n }

func TestNoSessionIsPickedWhileAnotherOnesRecordCantBeRead(t *testing.T) {
	p, _ := unreadProxy(t)
	other := unreadChild(t)
	putRecord(t, p, os.Getpid(), "me")
	second := putRecord(t, p, other, "me")
	release := holdFile(t, second)
	h := p.Harness()
	release()
	if h != nil || p.pinned != nil || p.ambiguous {
		t.Fatalf("picked %v, pinned %v", h, p.pinned)
	}
	if h := p.Harness(); h != nil || !p.ambiguous {
		t.Fatalf("two sessions of the name: %v", h)
	}
	if err := os.Remove(second); err != nil {
		t.Fatal(err)
	}
	if pidOf(p.Harness()) != os.Getpid() {
		t.Fatal("the only session must be picked")
	}
	defer holdFile(t, putRecord(t, p, other, "me"))()
	if pidOf(p.Harness()) != os.Getpid() {
		t.Fatal("already pinned: another record changes nothing")
	}
}

func TestAnUnreadableRecordOfAGoneProcessStopsNothing(t *testing.T) {
	p, _ := unreadProxy(t)
	putRecord(t, p, os.Getpid(), "me")
	left := filepath.Join(p.sessions, "999999999.json")
	putDoc(t, left, map[string]any{"pid": 999999999, "cwd": "/x", "name": "me"})
	defer holdFile(t, left)()
	if pidOf(p.Harness()) != os.Getpid() {
		t.Fatal("the live session must be picked")
	}
}

func TestASessionBelowTheHarnessIsNotTakenForItWhileItsRecordCantBeRead(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the harness as a shim's child is Windows only")
	}
	p, _ := unreadProxy(t)
	p.harnessPid = os.Getpid()
	own := putRecord(t, p, os.Getpid(), "me")
	putRecord(t, p, unreadChild(t), "another")
	release := holdFile(t, own)
	h := p.Harness()
	release()
	if h != nil {
		t.Fatalf("took pid %d", pidOf(h))
	}
	if pidOf(p.Harness()) != os.Getpid() {
		t.Fatal("the harness itself, once its record can be read")
	}
}

func TestAnInboxLookupThatCouldntReadTheRecordIsNotKept(t *testing.T) {
	f := newPipeFixture(t)
	f.bound(t, boundOpts{perm: "bypassPermissions"})
	if f.p.attachPipeRecord() == nil {
		t.Fatal("setup: no inbox")
	}
	f.p.attachPipeForget()
	f.p.recCache = map[string]recCached{}
	attachPipeCacheS = 3600
	release := holdFile(t, filepath.Join(f.sess, strconv.Itoa(os.Getpid())+".json"))
	h := f.p.attachPipeRecord()
	release()
	if h != nil {
		t.Fatalf("held: %v", h)
	}
	if f.p.attachPipeRecord() == nil {
		t.Fatal("the next look must read again")
	}
}

// recClocked gives p a clock of its own for how long a record couldn't be read.
func recClocked(p *Proxy) func(float64) {
	var mu sync.Mutex
	now := 100.0
	p.recClock = func() float64 { mu.Lock(); defer mu.Unlock(); return now }
	return func(at float64) { mu.Lock(); now = at; mu.Unlock() }
}

func saidUnread(p *Proxy) int { return strings.Count(logOf(p), `"ev": "session_record_unread"`) }

func TestARecordThatCantBeReadForLongIsLoggedOnceUntilItCanBe(t *testing.T) {
	p, _ := unreadProxy(t)
	other := unreadChild(t)
	set := recClocked(p)
	putRecord(t, p, os.Getpid(), "me")
	second := putRecord(t, p, other, "another")
	look := func(at float64, want int) {
		t.Helper()
		set(at)
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if h, r := p.Harness(), p.record(second); h != nil || r != nil {
					t.Errorf("at %v: harness %v, record %v", at, h, r)
				}
			}()
		}
		wg.Wait()
		if n := saidUnread(p); n != want {
			t.Fatalf("at %v: %d lines, want %d: %s", at, n, want, logOf(p))
		}
	}
	free := func() {
		t.Helper()
		if pidOf(p.Harness()) != os.Getpid() {
			t.Fatal("no harness though every record can be read")
		}
		p.pinned = nil
	}
	release := holdFile(t, second)
	look(100, 0)
	look(115, 0) // 15 s: not longer than that
	look(115.1, 1)
	look(900, 1)
	release()
	path, _ := json.Marshal(second)
	if s := logOf(p); !strings.Contains(s, `"path": `+string(path)+`, "error": "PermissionError"}`) {
		t.Fatal(s)
	}
	free()
	putRecord(t, p, other, "another one") // (its content was known: only a changed file is read again)
	release = holdFile(t, second)         // it could be read in between: counted from the start
	look(1000, 1)
	look(1015, 1)
	look(1016, 2)
	release()
	if err := os.Remove(second); err != nil {
		t.Fatal(err)
	}
	free()
	putRecord(t, p, other, "another")
	release = holdFile(t, second) // it was gone: this is another file
	look(1020, 2)
	look(1036, 3)
	release()
}

func TestAFolderOrALoopOfLinksInARecordsPlaceIsBrokenNotUnread(t *testing.T) {
	for what, put := range map[string]func(t *testing.T, path string){
		"folder": func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"loop": func(t *testing.T, path string) {
			linkLoopAt(t, path, filepath.Join(filepath.Dir(path), "back"))
			if _, err := os.Stat(path); err == nil || notThere(err) {
				t.Fatalf("no loop: %v", err)
			}
		},
	} {
		t.Run(what, func(t *testing.T) {
			p, _ := unreadProxy(t)
			other := unreadChild(t)
			set := recClocked(p)
			putRecord(t, p, os.Getpid(), "me")
			second := putRecord(t, p, other, "another")
			if p.record(second) == nil {
				t.Fatal("not read")
			}
			if err := os.Remove(second); err != nil {
				t.Fatal(err)
			}
			put(t, second)
			for _, at := range []float64{100, 200} {
				set(at)
				r, unread := p.readRecord(second)
				if _, kept := p.recCache[second]; r != nil || unread || kept {
					t.Fatalf("record %v, unread %v, kept %v", r, unread, kept)
				}
				if pidOf(p.Harness()) != os.Getpid() {
					t.Fatal("it stops the only session")
				}
			}
			if saidUnread(p) != 0 {
				t.Fatal(logOf(p))
			}
		})
	}
}

func TestAnEntryWhoseStatFailsIsUnread(t *testing.T) {
	p, path := unreadProxy(t)
	linkLoopAt(t, path, filepath.Join(filepath.Dir(path), "back"))
	if e, unread := p.reg.Read(ProxyIDOf(unreadAid)); e != nil || !unread {
		t.Fatalf("entry %v, unread %v", e, unread)
	}
}

func TestAKnownEntryCountsOnlyWhileItsProcessRuns(t *testing.T) {
	p, path := unreadProxy(t)
	pid, end := endingChild(t)
	putEntry(t, p, path)
	b, _ := os.ReadFile(path)
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	doc["pid"], doc["proc_start"] = pid, startOf(t, pid)
	putDoc(t, path, doc)
	id := ProxyIDOf(unreadAid)
	if e, _ := p.reg.Read(id); e == nil || e.Pid != pid {
		t.Fatalf("setup: %v", e)
	}
	if _, kept := p.reg.cache[id]; !kept {
		t.Fatal("setup: the entry isn't cached")
	}
	end()
	if e, unread := p.reg.Read(id); e != nil || unread || len(p.reg.Scan()) != 0 {
		t.Fatalf("entry %v, unread %v", e, unread)
	}
}

// A name no system call takes: the stat fails for another reason than "not there", without rights or a mock.
func TestARecordWhoseStatFailsIsUnread(t *testing.T) {
	p, _ := unreadProxy(t)
	path := filepath.Join(p.sessions, "1\x00.json")
	if _, err := os.Stat(path); err == nil || notThere(err) || linkLoop(err) {
		t.Fatalf("setup: %v", err)
	}
	if r, unread := p.readRecord(path); r != nil || !unread {
		t.Fatalf("record %v, unread %v", r, unread)
	}
}
