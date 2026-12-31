//go:build windows

package mirror

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccproto"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// mainWindows is mirror_serve on Windows: the inbox is a named pipe (pipeServer); next to the session record goes the
// <pid>.<hash>.key Claude Code publishes there (its peerToken, which every sender leads with and the mirror checks).
// Windows delivers from the proxy itself (Claude Code compares no pids there), so `ready` carries no "deliver", and
// the control channel is only watched for EOF. Never returns.
func mainWindows(name, sessions, sid string) {
	pid := os.Getpid()
	srv, err := newPipeServer("")
	if err != nil {
		os.Exit(1)
	}
	start, _ := pf.ProcStart(pid)
	now := time.Now().UnixMilli()
	tb := make([]byte, 16)
	_, _ = rand.Read(tb)
	token := hex.EncodeToString(tb)
	keyPath := filepath.Join(sessions, strconv.Itoa(pid)+"."+CCSocketKeyHash(srv.path)+".key")
	key := pyjson.Dumps(pyjson.Obj{{"peerToken", token}, {"procStartFt", start}, {"pidDomain", winPidDomain()}})
	if err := fsx.WritePrivateReplace(keyPath+"."+strconv.Itoa(pid)+".tmp", keyPath, key); err != nil {
		os.Exit(1)
	}
	var keyIno uint64
	if fi, err := os.Stat(keyPath); err == nil {
		keyIno = pf.InoAt(keyPath, fi)
	}
	recPath := filepath.Join(sessions, strconv.Itoa(pid)+".json")
	// win_mirror_record: field for field what Claude Code 2.1.318 writes there; no nameSource (it writes one only
	// for a derived name)
	rec := pyjson.Obj{{"pid", pid}, {"sessionId", sid}, {"cwd", ccproto.MirrorCwd + "/" + name}, {"startedAt", now},
		{"procStart", start}, {"version", ccproto.CCRecordVersion}, {"peerProtocol", 1}, {"peerFeatures", []any{}},
		{"kind", "interactive"}, {"entrypoint", "cli"}, {"pidDomain", winPidDomain()},
		{"messagingSocketPath", srv.path}, {"name", name}, {"nameSince", now}, {"updatedAt", now},
		{"status", "idle"}, {"statusUpdatedAt", now}}
	recIno, err := fsx.AtomicJSON(recPath, pyjson.Dumps(rec))
	if err != nil {
		fsx.UnlinkIfIno(keyPath, keyIno)
		os.Exit(1)
	}
	var outMu sync.Mutex
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			fsx.UnlinkIfIno(recPath, recIno)
			fsx.UnlinkIfIno(keyPath, keyIno)
			// Do not call srv.close() here: CloseHandle on s.pending blocks in the Windows kernel
			// while the main goroutine is in synchronous ConnectNamedPipe; os.Exit(0) closes all handles.
			os.Exit(0)
		})
	}
	out := bufio.NewWriter(os.Stdout)
	report := func(obj pyjson.Obj) {
		outMu.Lock()
		defer outMu.Unlock()
		if _, err := out.WriteString(pyjson.Dumps(obj) + "\n"); err != nil {
			cleanup()
		}
		if err := out.Flush(); err != nil {
			cleanup()
		}
	}
	sigs := make(chan os.Signal, 1)
	pf.NotifyStop(sigs)
	go func() {
		<-sigs
		cleanup()
	}()
	report(pyjson.Obj{{"ready", true}, {"pid", pid}, {"sock", srv.path}})
	go func() { // the control channel's EOF ends the mirror (Windows delivers from the proxy itself)
		buf := make([]byte, 65536)
		for {
			if _, err := os.Stdin.Read(buf); err != nil {
				cleanup()
				return
			}
		}
	}()
	slots := make(chan struct{}, ConnMax)
	serve := func(c *pipeConn) {
		defer func() { <-slots }()
		defer c.close()
		pp, err := c.clientPID()
		if err != nil {
			return
		}
		got := authedLine(c, token, readLimit)
		switch {
		case got.refused: // no auth line with the token our .key published: not a Claude Code sender
			report(pyjson.Obj{{"peer_pid", pp}, {"refused", "bad_token"}})
		case len(got.line) > 0: // empty connects are liveness probes from ListAgents
			report(pyjson.Obj{{"peer_pid", pp}, {"data", decodeReplace(got.line)}})
		}
	}
	for {
		c, err := srv.accept()
		if err != nil { // a mirror that can't accept ends (its records go); the proxy logs mirror_lost and respawns it
			cleanup()
		}
		select {
		case slots <- struct{}{}: // at most ConnMax connections in flight
			go serve(c)
		default:
			c.close()
		}
	}
}

// NotePipe is the pipe half of _bind_note_sock: a pipe like a mirror's, without a session record or key. drain reads
// nothing: it closes every client at once, and returns when the pipe can't take the next one. The pipe goes with the
// process.
func NotePipe() (path string, drain func() error, err error) {
	srv, err := newPipeServer("")
	if err != nil {
		return "", nil, err
	}
	return srv.path, func() error {
		defer srv.close()
		for {
			c, err := srv.accept()
			if err != nil {
				return err
			}
			c.close()
		}
	}, nil
}

// winPidDomain is win_pid_domain: Claude Code's pidDomain on Windows, "win32:" and the lowercased host name.
func winPidDomain() string {
	h, _ := os.Hostname()
	return "win32:" + strings.ToLower(h)
}
