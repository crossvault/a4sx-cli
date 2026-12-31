//go:build windows

package proxy

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

var notePipeRe = regexp.MustCompile(`^\\\\\.\\pipe\\LOCAL\\cc-msg-[0-9a-f]{32}$`)

// noteDirs: cc-socks folders whose AF_UNIX path would fit (a 30-byte profile) and wouldn't (45 bytes).
var noteDirs = map[string]string{
	"profile 30": `D:\` + strings.Repeat("u", 27) + `\AppData\Local\a4sx-run\a4sx\h\12345678\cc-socks`,
	"profile 45": `D:\` + strings.Repeat("u", 42) + `\AppData\Local\a4sx-run\a4sx\h\12345678\cc-socks`,
}

func openNotePipe(t *testing.T, path string) windows.Handle {
	t.Helper()
	name, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	return h
}

func brokenRules(t *testing.T, p *Proxy) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "flows.json")
	writeFlowsRaw(t, path, []byte("{broken json"))
	p.flows = NewFlowSource(p, path, nil)
	p.harnessOn.Store(true)
}

// A broken rules file blocks every peer: the session hears it at every length of the profile path, launched or
// attached, and the notice names a pipe Claude Code can reach.
func TestBrokenRulesAreToldAtEveryPathLength(t *testing.T) {
	for name, dir := range noteDirs {
		t.Run("launch, "+name, func(t *testing.T) {
			inbox, _, got := listenTestPipe(t, true)
			p, state := newWinClaudeProxy(t, inbox, os.Getpid(), true, strings.Repeat("ab", 16))
			p.sockdir = dir
			brokenRules(t, p)
			p.bindNoteSock()
			p.flowsStateNotice()
			if n := countProxyLogEvent(t, state, "flows_notice"); n != 1 {
				t.Fatalf("flows_notice count = %d; log=%s", n, readProxyLog(state))
			}
			lines := readPipeLines(t, got)
			if len(lines) != 2 || !strings.Contains(lines[1], FlowsInvalidText) {
				t.Fatalf("the session got %q", lines)
			}
			fr, _ := pyjson.LoadsObject([]byte(lines[1]))
			if from, _ := fr["from"].(string); from != "uds:"+p.noteSock || !notePipeRe.MatchString(p.noteSock) {
				t.Fatalf("from %q, note pipe %q", from, p.noteSock)
			}
		})
		t.Run("attach, "+name, func(t *testing.T) {
			old := attachPipeOn
			attachPipeOn = func() bool { return false } // to the watch
			t.Cleanup(func() { attachPipeOn = old })
			f := newAttachFixture(t)
			f.p.sockdir = dir
			brokenRules(t, f.p)
			f.p.bindNoteSock()
			conn, br := connectAttachWatcher(t, f)
			f.p.flowsStateNotice()
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			line, err := br.ReadString('\n')
			if err != nil || !strings.Contains(line, FlowsInvalidText) {
				t.Fatalf("the session got %q (%v); log=%s", line, err, readProxyLog(f.p.State))
			}
		})
	}
}

// Only this user and SYSTEM may open the pipe, and every client is closed with a clean end, one after the other.
func TestNotePipeIsPrivateAndClosesEveryClient(t *testing.T) {
	p := &Proxy{State: t.TempDir(), sockdir: noteDirs["profile 45"]}
	p.bindNoteSock()
	if !notePipeRe.MatchString(p.noteSock) || p.noteIno != 0 {
		t.Fatalf("note pipe %q, ino %d", p.noteSock, p.noteIno)
	}
	me, err := pf.UserSID()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		h := openNotePipe(t, p.noteSock)
		if i == 0 {
			_, aces, nullDACL, err := pf.ReadACLHandle(h)
			if err != nil || nullDACL || len(aces) == 0 {
				t.Fatalf("acl: %v, null %v, %d entries", err, nullDACL, len(aces))
			}
			for _, a := range aces {
				if a.SID != me && a.SID != "S-1-5-18" {
					t.Fatalf("an entry for %s", a.SID)
				}
			}
		}
		var n uint32
		if err := windows.ReadFile(h, make([]byte, 16), &n, nil); n != 0 || !errors.Is(err, windows.ERROR_BROKEN_PIPE) {
			t.Fatalf("client %d: read %d, %v", i, n, err)
		}
		_ = windows.CloseHandle(h)
	}
}

func TestNotePipeThatCantBeMadeIsLogged(t *testing.T) {
	old := newNotePipe
	t.Cleanup(func() { newNotePipe = old })
	newNotePipe = func() (string, func() error, error) { return "", nil, errors.New("no free pipe name") }
	p := &Proxy{State: t.TempDir()}
	p.bindNoteSock()
	if log := readProxyLog(p.State); p.noteSock != "" || !strings.Contains(log, `"note_sock_failed"`) ||
		!strings.Contains(log, "no free pipe name") {
		t.Fatalf("note pipe %q; log=%s", p.noteSock, log)
	}
}
