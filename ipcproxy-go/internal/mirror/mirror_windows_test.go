//go:build windows

package mirror

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

const winMirrorEnv = "A4SX_GO_TEST_WIN_MIRROR"

func TestWinMirrorHelper(t *testing.T) {
	d := os.Getenv(winMirrorEnv)
	if d == "" {
		t.Skip("child process of TestWindowsMirrorEndToEnd only")
	}
	Main("reviewer", d, filepath.Join(d, "socks"), "11111111-2222-4333-8444-555555555555")
}

func sendTo(t *testing.T, pipe string, data string) {
	t.Helper()
	h := dialPipe(t, pipe)
	defer windows.CloseHandle(h)
	if data != "" {
		var n uint32
		if err := windows.WriteFile(h, []byte(data), &n, nil); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 16)
	var k uint32
	_ = windows.ReadFile(h, buf, &k, nil) // until the mirror closes its end: one connection at a time
}

// The Windows mirror end to end, as Claude Code meets it: a named pipe (not an AF_UNIX socket, which Claude Code
// can't open there), its session record (pidDomain, the pipe as messagingSocketPath) and its private
// <pid>.<hash>.key with the peerToken. A sender that leads with that token is reported, one with another token is
// refused, an empty connect is a probe; the control channel's EOF ends it and its files go.
func TestWindowsMirrorEndToEnd(t *testing.T) {
	d := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestWinMirrorHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), winMirrorEnv+"="+d)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	lines := make(chan map[string]any, 16)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			var m map[string]any
			if json.Unmarshal(sc.Bytes(), &m) == nil {
				lines <- m
			}
		}
		close(lines)
	}()
	next := func() map[string]any {
		select {
		case m := <-lines:
			return m
		case <-time.After(10 * time.Second):
			t.Fatal("the mirror said nothing")
		}
		return nil
	}
	ready := next()
	pipe, _ := ready["sock"].(string)
	if ready["ready"] != true || !strings.HasPrefix(pipe, PipePrefix) || ready["deliver"] != nil {
		t.Fatalf("ready %v", ready)
	}
	pid := int(ready["pid"].(float64))
	recPath := filepath.Join(d, fmtInt(pid)+".json")
	var rec map[string]any
	b, _ := os.ReadFile(recPath)
	if json.Unmarshal(b, &rec) != nil || rec["messagingSocketPath"] != pipe || rec["pidDomain"] != winPidDomain() ||
		rec["nameSource"] != nil {
		t.Fatalf("record %s", b)
	}
	keyPath := filepath.Join(d, fmtInt(pid)+"."+CCSocketKeyHash(pipe)+".key")
	var key map[string]any
	b, _ = os.ReadFile(keyPath)
	if json.Unmarshal(b, &key) != nil || len(key["peerToken"].(string)) != 32 {
		t.Fatalf("key %s", b)
	}
	if !pf.OwnedPrivatePath(keyPath, 0o077) {
		t.Fatal("the .key isn't private")
	}
	tok := key["peerToken"].(string)
	sendTo(t, pipe, `{"type":"auth","token":"`+tok+`"}`+"\n"+`{"to":"reviewer","text":"hi"}`+"\n")
	if m := next(); m["data"] != `{"to":"reviewer","text":"hi"}` || int(m["peer_pid"].(float64)) != os.Getpid() {
		t.Fatalf("report %v", m)
	}
	sendTo(t, pipe, `{"type":"auth","token":"wrong"}`+"\n"+`{"text":"x"}`+"\n")
	if m := next(); m["refused"] != "bad_token" {
		t.Fatalf("report %v", m)
	}
	sendTo(t, pipe, "") // a probe: nothing reported
	sendTo(t, pipe, `{"type":"auth","token":"`+tok+`"}`+"\n"+`{"n":2}`+"\n")
	if m := next(); m["data"] != `{"n":2}` {
		t.Fatalf("after the probe: %v", m)
	}
	stdin.Close() // the proxy's end of the control channel: the mirror ends, its files go
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the mirror didn't end on the control channel's EOF")
	}
	for _, p := range []string{recPath, keyPath} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s outlived the mirror", p)
		}
	}
}

func fmtInt(n int) string { return strconv.Itoa(n) }
