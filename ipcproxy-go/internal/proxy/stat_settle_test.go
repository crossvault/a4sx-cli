package proxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// Two writes of the same size within one clock tick leave the same mtime and size, on Windows the whole StatKey:
// what was read from a file may be cached only once its mtime is pf.StatSettle old.

func settleProxy(t *testing.T) *Proxy {
	t.Helper()
	dir := t.TempDir()
	p := &Proxy{ID: "p-test", State: dir, sessions: dir, Island: "isl", conf: map[string]any{},
		recCache: map[string]recCached{}}
	t.Cleanup(func() {
		if p.logFh != nil {
			p.logFh.Close()
		}
	})
	return p
}

// put writes body with the mtime `at`, in place or through a temp file renamed over it.
func put(t *testing.T, path, body string, at time.Time, replace bool) {
	t.Helper()
	dst := path
	if replace {
		dst = path + ".tmp"
	}
	if err := os.WriteFile(dst, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(dst, at, at); err != nil {
		t.Fatal(err)
	}
	if replace {
		if err := os.Rename(dst, path); err != nil {
			t.Fatal(err)
		}
	}
}

// settleCase is one cached reader: body(v) is a file of the same size for v "a" and "b", read what the reader
// makes of it ("a", "b", or "" for nothing).
type settleCase struct {
	name string
	make func(t *testing.T) (path string, body func(v string) string, read func() string)
}

func settleCases() []settleCase {
	return []settleCase{
		{"flows", func(t *testing.T) (string, func(string) string, func() string) {
			p := settleProxy(t)
			path := filepath.Join(p.State, "flows.json")
			fs := NewFlowSource(p, path, nil)
			body := func(v string) string {
				b, _ := json.Marshal(map[string]any{"version": 1, "flows": []any{map[string]any{
					"from_aid": "I" + strings.Repeat(v, 43), "to_aid": "I" + strings.Repeat("Z", 43)}}})
				return string(b)
			}
			return path, body, func() string {
				fs.Poll(false)
				entries, _ := fs.snapshot()
				if len(entries) != 1 {
					return ""
				}
				from, _ := entries[0].aidSide("from")
				return from[1:2]
			}
		}},
		{"registry", func(t *testing.T) (string, func(string) string, func() string) {
			p := settleProxy(t)
			st, err := pf.ProcStart(os.Getpid())
			if err != nil {
				t.Skipf("no process start time here: %v", err)
			}
			aid := "I" + strings.Repeat("C", 43)
			id := ProxyIDOf(aid)
			r := NewRegistry(p, p.State, p.State)
			body := func(v string) string {
				b, _ := json.Marshal(map[string]any{"v": 1, "proxy_id": id, "aid": aid, "name": v, "island": "isl",
					"pid": os.Getpid(), "proc_start": st, "sock": filepath.Join(r.Path, id+".sock")})
				return string(b)
			}
			return filepath.Join(r.Path, id+".json"), body, func() string {
				if e, _ := r.Read(id); e != nil {
					return e.Name
				}
				return ""
			}
		}},
		{"session record", func(t *testing.T) (string, func(string) string, func() string) {
			p := settleProxy(t)
			path := filepath.Join(p.sessions, "1.json")
			body := func(v string) string { return `{"pid":1,"cwd":"/x","name":"` + v + `"}` }
			return path, body, func() string {
				n, _ := p.record(path)["name"].(string)
				return n
			}
		}},
		{"identity", func(t *testing.T) (string, func(string) string, func() string) {
			b, path, _ := settleBook(t)
			return path, identityBody, func() string {
				b.scan()
				if aid := b.local["bob"]; aid != "" {
					return aid[1:2]
				}
				return ""
			}
		}},
		{"cert", func(t *testing.T) (string, func(string) string, func() string) {
			b, _, path := settleBook(t)
			certs, names := map[string]string{}, map[string]string{}
			for _, v := range []string{"a", "b"} {
				der, aid := settleCert(t)
				certs[v], names[aid] = der, v
			}
			return path, func(v string) string { return certs[v] }, func() string {
				delete(b.mesh, "bob") // an address read once stays known: ask what this scan reads
				b.scan()
				for aid := range b.mesh["bob"] {
					return names[aid]
				}
				return ""
			}
		}},
	}
}

func identityBody(v string) string { return `{"v": 1, "aid": "I` + strings.Repeat(v, 43) + `"}` }

// settleBook is the cells of this computer, with the folders of one neighbour «bob».
func settleBook(t *testing.T) (b *cellAddresses, identity, cert string) {
	t.Helper()
	root := t.TempDir()
	p := settleProxy(t)
	p.localMode, p.State = true, filepath.Join(root, "agents", "alice", "state")
	if err := os.MkdirAll(p.State, 0o700); err != nil {
		t.Fatal(err)
	}
	p.conf = map[string]any{"mesh": map[string]any{"key_root": filepath.Join(root, "keys")}}
	identity = filepath.Join(root, "agents", "bob", "identity.json")
	cert = filepath.Join(root, "keys", "bob", "mesh", "msh_1", "cert.der")
	for _, f := range []string{identity, cert} {
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return newCellAddresses(p, mono), identity, cert
}

// settleCert is a new certificate and the address it gives; all of them have the same size.
func settleCert(t *testing.T) (der, aid string) {
	t.Helper()
	dir := t.TempDir()
	id, err := mesh.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "cert.der"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw), id.Aid
}

func eachSettleCase(t *testing.T, f func(t *testing.T, path string, body func(string) string, read func() string)) {
	for _, c := range settleCases() {
		t.Run(c.name, func(t *testing.T) {
			path, body, read := c.make(t)
			if len(body("a")) != len(body("b")) {
				t.Fatal("setup: the two bodies must have the same size")
			}
			f(t, path, body, read)
		})
	}
}

func wantRead(t *testing.T, read func() string, want, what string) {
	t.Helper()
	if got := read(); got != want {
		t.Fatalf("%s: read %q, want %q", what, got, want)
	}
}

func TestTwoWritesInOneTickAreBothSeen(t *testing.T) {
	for _, replace := range []bool{false, true} {
		how := map[bool]string{false: "in place", true: "by replace"}[replace]
		t.Run(how, func(t *testing.T) {
			eachSettleCase(t, func(t *testing.T, path string, body func(string) string, read func() string) {
				at := time.Now()
				put(t, path, body("a"), at, replace)
				wantRead(t, read, "a", "the first write")
				if time.Since(at) >= pf.StatSettle {
					t.Skip("this machine took over 2 s for one write and read")
				}
				put(t, path, body("b"), at, replace)
				wantRead(t, read, "b", "a second write with the same mtime and size")
			})
		})
	}
}

// The cache still works: a settled file is not read again (its content is changed here behind an equal stat).
func TestASettledFileIsServedFromTheCache(t *testing.T) {
	eachSettleCase(t, func(t *testing.T, path string, body func(string) string, read func() string) {
		at := time.Now().Add(-10 * time.Second)
		put(t, path, body("a"), at, false)
		wantRead(t, read, "a", "the first read")
		put(t, path, body("b"), at, false)
		wantRead(t, read, "a", "an unchanged stat of a settled file")
		// and a fresh write drops the old value for good: it can't come back when the old stat does
		put(t, path, body("b"), time.Now(), false)
		wantRead(t, read, "b", "a fresh write")
		put(t, path, body("b"), at, false)
		wantRead(t, read, "b", "the old stat again")
	})
}

func TestAnMtimeInTheFutureIsNotCached(t *testing.T) {
	eachSettleCase(t, func(t *testing.T, path string, body func(string) string, read func() string) {
		at := time.Now().Add(time.Hour)
		put(t, path, body("a"), at, false)
		wantRead(t, read, "a", "the first write")
		put(t, path, body("b"), at, false)
		wantRead(t, read, "b", "a second write with the same future mtime")
	})
}

// A settled "a", then a file that can't be used, then "b" behind the stat "a" had: "a" is gone for good.
func TestAnOlderValueNeverComesBack(t *testing.T) {
	for _, between := range []string{"damaged", "missing"} {
		t.Run(between, func(t *testing.T) {
			eachSettleCase(t, func(t *testing.T, path string, body func(string) string, read func() string) {
				at := time.Now().Add(-10 * time.Second)
				put(t, path, body("a"), at, false)
				wantRead(t, read, "a", "the first read")
				if between == "damaged" {
					put(t, path, "x", time.Now(), false)
					read()
				} else {
					kept := filepath.Join(filepath.Dir(path), "kept") // the same file comes back, with its inode
					if err := os.Rename(path, kept); err != nil {
						t.Fatal(err)
					}
					read()
					if err := os.Rename(kept, path); err != nil {
						t.Fatal(err)
					}
				}
				put(t, path, body("b"), at, false)
				wantRead(t, read, "b", "the old stat again")
			})
		})
	}
}

// Asked as a message asks (FlowSource.Denied), with the folders read in between.
func TestBothAddressesOfANeighbourWrittenInOneTickCount(t *testing.T) {
	for _, what := range []string{"identity", "cert"} {
		for _, replace := range []bool{false, true} {
			t.Run(what+map[bool]string{false: " in place", true: " by replace"}[replace], func(t *testing.T) {
				r := newRig(t, "")
				b, ident, cert := settleBook(t)
				r.p.localMode, r.p.State, r.p.conf = true, b.p.State, b.p.conf
				at := time.Now()
				der, certAid := settleCert(t)
				path, one, two := ident, identityBody("a"), identityBody("b")
				aid1, aid2, key := "I"+strings.Repeat("a", 43), "I"+strings.Repeat("b", 43), certAid
				if what == "cert" {
					path, key = cert, bB
					one, aid1 = der, certAid
					two, aid2 = settleCert(t)
					put(t, ident, identityBody("B"), at.Add(-time.Minute), false)
				} else {
					put(t, cert, der, at.Add(-time.Minute), false)
				}
				if len(one) != len(two) {
					t.Fatal("setup: the two bodies must have the same size")
				}
				put(t, path, one, at, replace)
				r.put(denyDoc(bA, key, ""))
				r.start()
				if !r.fs.Denied(who(bA, "alice"), who(aid1, "bob")) {
					t.Fatal("the first address isn't known")
				}
				put(t, path, two, at, replace)
				if !r.fs.Denied(who(bA, "alice"), who(aid2, "bob")) {
					t.Error("the second address isn't known")
				}
				if r.fs.Denied(who(bA, "alice"), who(bC, "carol")) {
					t.Error("refused too much")
				}
			})
		}
	}
}

// "Not settled" must never look like "missing", nor the other way round: what applied stays for FlowGoneS.
func TestFlowsDeletedRightAfterAWriteAreMissingAsAfterASettledOne(t *testing.T) {
	for _, age := range []time.Duration{0, 10 * time.Second} {
		p := settleProxy(t)
		path := filepath.Join(p.State, "flows.json")
		put(t, path, `{"version":1,"flows":[{"from_aid":"*","to_aid":"I`+strings.Repeat("Z", 43)+`"}]}`, time.Now().Add(-age), false)
		now := 1000.0
		fs := newFlowSource(p, path, nil, func() float64 { return now })
		if fs.StateNow() != "ok" || len(fs.Live()) != 1 {
			t.Fatalf("setup: state %s", fs.StateNow())
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if fs.Poll(false) || fs.goneAt == nil || len(fs.Live()) != 1 {
			t.Fatalf("right after the delete: state %s, %d live flows", fs.StateNow(), len(fs.Live()))
		}
		now += FlowGoneS
		if !fs.Poll(false) || fs.StateNow() != "missing" || len(fs.Live()) != 0 {
			t.Fatalf("FlowGoneS later: state %s, %d live flows", fs.StateNow(), len(fs.Live()))
		}
	}
}
