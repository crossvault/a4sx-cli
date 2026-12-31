//go:build darwin || linux

package attachcmd

import (
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func openSlave(t *testing.T, m *os.File, name string) *os.File {
	t.Helper()
	s, err := os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close(); _ = m.Close() })
	return s
}

func echoOn(t *testing.T, f *os.File) bool {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(f.Fd()), ioctlGetTermios)
	if err != nil {
		t.Fatal(err)
	}
	return tio.Lflag&unix.ECHO != 0
}

// inputLeft reports whether anything typed is still waiting, a half line too.
func inputLeft(t *testing.T, f *os.File) bool {
	t.Helper()
	fd := int(f.Fd())
	tio, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		t.Fatal(err)
	}
	tio.Lflag &^= unix.ICANON
	tio.Cc[unix.VMIN], tio.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(fd, ioctlSetTermios, tio); err != nil {
		t.Fatal(err)
	}
	n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 50)
	if err != nil {
		t.Fatal(err)
	}
	return n > 0
}

// At a terminal the code isn't shown, the rest of a paste never reaches what runs next, and echo is on again after.
func TestReadCodeAtATerminal(t *testing.T) {
	type part struct {
		after time.Duration
		text  string
	}
	for _, c := range []struct {
		name   string
		typed  []part
		signal syscall.Signal
		want   string
		status int
	}{
		{name: "typed", typed: []part{{0, testCellCode + "\n"}}, want: testCellCode},
		{name: "a paste in parts", typed: []part{{0, "\x1b[200~" + testCellCode + "\r\n"}, {150 * time.Millisecond, "late\n"}, {100 * time.Millisecond, "\n\x1b[201~"}}, want: testCellCode},
		{name: "a slow paste, half a line at a time", typed: []part{{0, testCellCode + "\n"}, {200 * time.Millisecond, "late"}, {200 * time.Millisecond, "late"}, {200 * time.Millisecond, "\n"}}, want: testCellCode},
		{name: "a word, then the code", typed: []part{{0, "hello\n"}, {150 * time.Millisecond, testCellCode + "\n"}}, want: "hello"},
		{name: "ended", typed: []part{{0, "\x04"}}, status: 1},
		{name: "half typed, then stopped", typed: []part{{0, testCellCode[:20]}}, signal: syscall.SIGTERM, status: 143},
		{name: "Ctrl-\\", typed: []part{{0, testCellCode[:20]}}, signal: syscall.SIGQUIT, status: 131},
		{name: "interrupted", typed: []part{{0, testCellCode[:20]}}, signal: syscall.SIGINT, status: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			person, program := openPTY(t)
			old := codeStdin
			codeStdin = program
			t.Cleanup(func() { codeStdin = old })
			pr, pw := io.Pipe()
			prompted := make(chan struct{})
			go func() {
				_, _ = pr.Read(make([]byte, 200))
				close(prompted)
				_, _ = io.Copy(io.Discard, pr)
			}()
			typed := make(chan struct{})
			go func() {
				defer close(typed)
				<-prompted
				for _, p := range c.typed {
					time.Sleep(p.after)
					_, _ = person.WriteString(p.text)
				}
				if c.signal != 0 {
					time.Sleep(50 * time.Millisecond)
					_ = syscall.Kill(os.Getpid(), c.signal)
				}
			}()
			raw, err := readCodeInput(cli.Streams{Out: io.Discard, Err: pw}, "Code: ")
			status := 0
			if x, ok := err.(*cli.ExitError); ok {
				if status = x.Status; status == 0 {
					status = 1
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if cleanCellCode(raw) != c.want || status != c.status {
				t.Errorf("read %q, status %d", raw, status)
			}
			<-typed // what came in parts, all of it
			if !echoOn(t, program) {
				t.Error("typing stays hidden")
			}
			if inputLeft(t, program) {
				t.Error("something is left for what runs next")
			}
			_, _ = program.WriteString("END")
			shown := make([]byte, 4096)
			n, _ := person.Read(shown)
			if strings.Contains(string(shown[:n]), testCellCode[:12]) || strings.Contains(string(shown[:n]), "late") {
				t.Errorf("shown: %q", shown[:n])
			}
		})
	}
}

// Stopped between the request and the stored key: the key goes back if there is one, nothing is stored, and the person
// reads what became of the code.
func TestStoppedBeforeTheKeyIsStored(t *testing.T) {
	for _, c := range []struct {
		name    string
		at      string // the request that a4sx is stopped in
		answers bool   // the redeem request is still answered after the stop
		older   bool   // an older key has the cell's name
		revoke  int
		revoked bool
		want    string
	}{
		{name: "no answer", at: cellRedeem, want: "the code may be used"},
		{name: "the answer comes after it", at: cellRedeem, answers: true, revoke: 200, revoked: true, want: "stopped. The new cell's key was revoked"},
		{name: "asking about the older key", at: storeTestOldKey, older: true, revoke: 200, revoked: true, want: "stopped. The new cell's key was revoked"},
		{name: "asking for the mesh's name", at: storeTestNewKey, revoke: 200, revoked: true, want: "stopped. The new cell's key was revoked"},
		{name: "the key can't be given back", at: storeTestNewKey, revoke: 500, revoked: true, want: "couldn't confirm"},
	} {
		t.Run(c.name, func(t *testing.T) {
			done := make(chan struct{})
			f := newStoreFixture(t, func(r *http.Request) (*http.Response, error) {
				token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				switch {
				case strings.HasSuffix(r.URL.Path, "/revoke"):
					return jsonResp(c.revoke, `{"ok":true}`), nil
				case r.URL.Path == c.at || token == c.at && token != "":
					_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
					if c.answers {
						time.Sleep(200 * time.Millisecond)
						break
					}
					select {
					case <-done:
					case <-time.After(8 * time.Second): // not noticed: end with a red test, not a hanging one
					}
					return nil, errors.New("late")
				}
				if r.URL.Path == cellRedeem {
					return jsonResp(200, redeemOK(nil)), nil
				}
				return jsonResp(200, `{"name":"lab"}`), nil
			})
			defer close(done)
			path := cellKeyPath(storeTestMesh, storeTestName)
			if c.older {
				f.seedStoredKey(t, storeTestMesh, storeTestName, storeTestOldKey, storeTestBase)
			}
			pipeIn(t, testCellCode+"\n")
			_, err := newCell(f.streams, "-", "")
			if err == nil || !strings.Contains(exitWords(err), c.want) {
				t.Errorf("err %v", err)
			}
			if got := slices.Contains(f.revokedTokens(), storeTestNewKey); got != c.revoked {
				t.Errorf("the new key given back: %v", got)
			}
			if asked := slices.ContainsFunc(f.getMeshCalls(), func(w wireCall) bool { return w.Token == storeTestNewKey }); asked != (c.at == storeTestNewKey) {
				t.Errorf("a request with the new key: %v", asked)
			}
			if said := f.streams.Err.(interface{ String() string }).String(); strings.Contains(said, "being revoked") != c.revoked {
				t.Errorf("said meanwhile: %q", said)
			}
			if raw, err := os.ReadFile(path); c.older != (err == nil) || strings.Contains(string(raw), storeTestNewKey) {
				t.Errorf("the key file: %v", err)
			}
		})
	}
}

// Stopped once the key is in its file: until the cell is listed and said to be stored, everything goes back; from then on
// the cell stays, but nothing may be started.
func TestStoppedOnceTheKeyIsWritten(t *testing.T) {
	stopNow := func() {
		sigSeen := make(chan os.Signal, 1)
		signal.Notify(sigSeen, os.Interrupt)
		defer signal.Stop(sigSeen)
		_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
		select {
		case <-sigSeen:
		case <-time.After(2 * time.Second):
			t.Fatal("SIGINT not delivered")
		}
	}
	for _, listed := range []bool{false, true} {
		f := newStoreFixture(t, func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == cellRedeem {
				return jsonResp(200, redeemOK(nil)), nil
			}
			return jsonResp(200, `{"name":"lab"}`), nil
		})
		writeCellKey = func(path, key string, meta cli.Obj) error {
			err := storeKey(path, key, meta)
			if _, serr := os.Stat(path); serr != nil {
				t.Errorf("no key was written: %v", serr)
			}
			if !listed {
				stopNow()
			}
			return err
		}
		t.Cleanup(func() { writeCellKey = storeKey })
		pipeIn(t, testCellCode+"\n")
		store, err := CellByCode(f.streams, "-")
		if err != nil {
			t.Fatal(err)
		}
		said := false
		cell, err := store("", func(*cli.Cell) { said = true; stopNow() })
		_, kerr := os.Stat(cellKeyPath(storeTestMesh, storeTestName))
		_, jerr := os.Stat(strings.TrimSuffix(cellKeyPath(storeTestMesh, storeTestName), ".key") + ".json")
		lst, lerr := cli.CellsList(f.streams)
		if lerr != nil {
			t.Fatal(lerr)
		}
		revoked := slices.Contains(f.revokedTokens(), storeTestNewKey)
		if err == nil || (cell != nil) != listed || said != listed || (kerr == nil) != listed || (jerr == nil) != listed ||
			(len(lst.Cells) == 1) != listed || revoked == listed {
			t.Errorf("listed %v: err %v, cell %v, said %v, key %v, beside it %v, list %d, given back %v", listed, err, cell, said, kerr, jerr, len(lst.Cells), revoked)
		}
		var x *cli.ExitError
		if listed && (!errors.As(err, &x) || x.Status != 130 || x.Text != "") {
			t.Errorf("ends with %#v", err)
		}
	}
}

// Once the cell is stored, a stop ends a4sx as usual again. In a process of its own, because it ends by the signal.
func TestAStopEndsA4sxAgainOnceTheCellIsStored(t *testing.T) {
	const child = "A4SX_TEST_STOP_AFTER_STORE"
	if os.Getenv(child) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestAStopEndsA4sxAgainOnceTheCellIsStored$", "-test.v")
		cmd.Env = append(os.Environ(), child+"=1")
		out, _ := cmd.CombinedOutput()
		if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
			t.Errorf("ended with %v: %s", cmd.ProcessState, out)
		}
		return
	}
	f := newStoreFixture(t, func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == cellRedeem {
			return jsonResp(200, redeemOK(nil)), nil
		}
		return jsonResp(200, `{"name":"lab"}`), nil
	})
	pipeIn(t, testCellCode+"\n")
	if _, err := newCell(f.streams, "-", ""); err != nil {
		t.Fatal(err)
	}
	_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
	time.Sleep(3 * time.Second)
}
