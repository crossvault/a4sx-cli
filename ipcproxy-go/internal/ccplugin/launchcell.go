package ccplugin

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccpipe"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccproto"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// The a4sx_mesh tools inside an `a4sx launch` cell, which has no `cell attach` binding: amdx's _cca_launch_ctx,
// _cca_launch_tool, _grok_mesh_peers and _grok_mesh_send.

const (
	launchOverlayMarker = ".a4sx-overlay"
	launchHrunMarker    = ".a4sx-hrun"
	launchDiagFile      = "a4sx-diagnose.json"
)

var (
	agentNameRe  = regexp.MustCompile(`\A[a-z0-9][a-z0-9._-]{0,47}\z`)
	recordNameRe = regexp.MustCompile(`\A[0-9]{1,10}\.json\z`)
	mirrorPipeRe = regexp.MustCompile(`\A\\\\\.\\pipe\\LOCAL\\cc-msg-[0-9a-f]{32}\z`)
	// launchSendWait bounds one send to a mirror.
	launchSendWait = 10 * time.Second
)

type launchCell struct {
	overlay, name, run string // run is "" when the cell's runtime dir is gone
	doc                map[string]any
}

type launchPeer struct {
	sock string
	pid  int
}

func isRegular(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

var procFactsFunc = readProcFacts

// launchAbove is _cca_launch_above: whether host is the Claude Code that the running launch of agent name started:
// that launch's process is above it, with no other Claude Code session in between. The environment alone is no proof:
// whatever a cell starts inherits it, and may outlive the cell. name "": any agent's launch, other sessions in between
// or not; its lock must be held too (a crashed launch leaves its record, and pids are reused). What can't
// be read counts as one then.
func launchAbove(host HostIdentity, name string) bool {
	if !host.Valid() {
		return false
	}
	root := filepath.Join(StateHome(), "a4sx", "agents")
	names := []string{name}
	if name == "" {
		names = nil
		agents, err := os.ReadDir(root)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return true
		}
		for _, a := range agents {
			names = append(names, a.Name())
		}
	}
	pids := map[int][]string{}
	for _, a := range names {
		d := filepath.Join(root, a, "state")
		ents, err := os.ReadDir(d)
		if err != nil && name == "" && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			return true
		}
		for _, e := range ents {
			if n := e.Name(); strings.HasPrefix(n, "launch-") && strings.HasSuffix(n, ".json") {
				lock := filepath.Join(d, strings.TrimSuffix(n, "json")+"lock")
				if pid, ok := pyjson.Int(readAttachJSON(filepath.Join(d, n))["pid"]); ok {
					pids[int(pid)] = append(pids[int(pid)], lock)
				} else if name == "" && lockHeld(lock) {
					return true
				}
			}
		}
	}
	minPID := 0 // process 1 may be the launch (a container)
	if runtime.GOOS == "windows" {
		minPID = 4
	}
	pid, childStart := host.PID, ""
	for hop := 0; hop < maxHostHops && pid > minPID; hop++ {
		f, ok := procFactsFunc(pid)
		if !ok || !f.mine || (hop > 0 && !startedAfter(childStart, f.start)) {
			return false
		}
		if hop > 0 && len(pids[pid]) > 0 && (name != "" || slices.ContainsFunc(pids[pid], lockHeld)) {
			return true
		}
		if hop > 0 && name != "" && isClaudeArgv(f.argv) && ccKind(HostIdentity{PID: pid, Start: f.start}) != nil {
			return false // a session of its own: host runs inside it
		}
		childStart, pid = f.start, f.ppid
	}
	return false
}

// lockHeld is _ahp_lock_held: whether another process holds the launch lock file path now; never creates it.
func lockHeld(path string) bool {
	f, err := pf.OpenNoFollow(path, os.O_RDWR, 0o600)
	if err != nil {
		return false
	}
	defer f.Close()
	return pf.LockNB(f.Fd()) != nil
}

// maybeLaunched is _cca_maybe_launched: for a session findLaunchCell doesn't prove to be a launched cell, whether
// anything says it may be one. It then takes over no other cell.
func maybeLaunched(host HostIdentity) bool {
	if os.Getenv("A4SX_HARNESS") != "" || os.Getenv("A4SX_MESH_SESSION") != "" {
		return true
	}
	if _, err := os.Lstat(filepath.Join(UserClaudeDir(), launchOverlayMarker)); err == nil {
		return true
	}
	return launchAbove(host, "")
}

// maybeCell is _cca_maybe_cell: for a session no cell was found for, whether it may be one all the same (or that can't
// be told), so it is never told to attach.
func maybeCell(host HostIdentity) bool {
	return !host.Valid() || os.Getenv("A4SX_CELL") != "" || maybeLaunched(host) || attachUnreadable()
}

// attachUnreadable is _cca_unreadable: an attach file is there but can't be read: which session holds which cell can't
// be told.
func attachUnreadable() bool {
	for _, n := range []string{"sessions.json", "bindings.json"} {
		p := filepath.Join(AttachRoot(), n)
		if _, err := os.Lstat(p); err == nil && readAttachJSON(p) == nil {
			return true
		}
	}
	return false
}

// findLaunchCell is _cca_launch_ctx: the launched cell this session is, or nil.
func findLaunchCell(host HostIdentity) *launchCell {
	ov := os.Getenv("CLAUDE_CONFIG_DIR")
	if ov == "" || os.Getenv("A4SX_MESH_SESSION") != "1" || os.Getenv("A4SX_HARNESS") != "1" {
		return nil
	}
	ov = realPath(ov)
	parent := filepath.Dir(ov)
	name := filepath.Base(parent)
	if filepath.Base(ov) != "claude" || filepath.Dir(parent) != realPath(filepath.Join(StateHome(), "a4sx", "harness")) ||
		!agentNameRe.MatchString(name) || !isRegular(filepath.Join(ov, launchOverlayMarker)) || !launchAbove(host, name) {
		return nil
	}
	c := &launchCell{overlay: ov, name: name, run: os.Getenv("XDG_RUNTIME_DIR")}
	if c.run == "" || !isRegular(filepath.Join(c.run, launchHrunMarker)) {
		c.run = ""
	}
	doc := readAttachJSON(filepath.Join(ov, launchDiagFile))
	_, hasMeshes := doc["meshes"].([]any)
	switch {
	case pyjson.EqInt(doc["v"], 1) && strField(doc, "agent") == name && hasMeshes:
		c.doc = doc
	case strField(doc, "cell") == name: // the Go launch's own form: its cell and mesh, flat
		c.doc = map[string]any{"launch": doc}
	}
	return c
}

// peers is _grok_mesh_peers: the cell's own proxy's mirror records, live, their sockets in its runtime dir.
func (c *launchCell) peers() map[string]launchPeer {
	out := map[string]launchPeer{}
	sdir := filepath.Join(c.overlay, "sessions")
	socks := realPath(filepath.Join(c.run, "cc-socks")) + string(filepath.Separator)
	ents, _ := os.ReadDir(sdir)
	for _, e := range ents {
		if !recordNameRe.MatchString(e.Name()) {
			continue
		}
		r := readAttachJSON(filepath.Join(sdir, e.Name()))
		pid, ok := pyjson.Int(r["pid"])
		peer, sock := strField(r, "name"), strField(r, "messagingSocketPath")
		if !ok || pid <= 0 || pid >= 1<<22 || peer == "" || strField(r, "cwd") != ccproto.MirrorCwd+"/"+peer {
			continue
		}
		if runtime.GOOS == "windows" {
			ok = mirrorPipeRe.MatchString(sock)
		} else {
			ok = strings.HasPrefix(realPath(sock), socks)
		}
		if _, err := pf.ProcStart(int(pid)); !ok || err != nil {
			continue
		}
		out[peer] = launchPeer{sock: sock, pid: int(pid)}
	}
	return out
}

// ownSock is this server's own reply address, which the proxy's envelope check needs (_grok_mesh_own_socket): on
// Windows a name only, elsewhere a socket in the cell's runtime dir that is read and dropped.
var ownSock string

func (c *launchCell) ownSocket() (string, error) {
	if ownSock != "" {
		return ownSock, nil
	}
	if runtime.GOOS == "windows" {
		var b [16]byte
		_, _ = rand.Read(b[:])
		ownSock = `\\.\pipe\LOCAL\cc-msg-` + hex.EncodeToString(b[:])
		return ownSock, nil
	}
	path := filepath.Join(c.run, "cc-socks", strconv.Itoa(os.Getpid())+"-mcp.sock")
	_ = os.Remove(path)
	old := pf.Umask(0o077)
	ln, err := net.Listen("unix", path)
	pf.Umask(old)
	if err != nil {
		return "", err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	ownSock = path
	return ownSock, nil
}

// closeOwnSocket removes the socket file when the server ends.
func closeOwnSocket() {
	if ownSock != "" && runtime.GOOS != "windows" {
		_ = os.Remove(ownSock)
	}
	ownSock = ""
}

// hasDeadPeer reports whether sessions still holds a leftover mirror record for target whose process is dead.
func (c *launchCell) hasDeadPeer(target string) bool {
	sdir := filepath.Join(c.overlay, "sessions")
	ents, err := os.ReadDir(sdir)
	if err != nil {
		return false
	}
	for _, e := range ents {
		if !recordNameRe.MatchString(e.Name()) {
			continue
		}
		r := readAttachJSON(filepath.Join(sdir, e.Name()))
		pid, ok := pyjson.Int(r["pid"])
		peer := strField(r, "name")
		if ok && pid > 0 && pid < 1<<22 && peer == target && strField(r, "cwd") == ccproto.MirrorCwd+"/"+peer {
			return true
		}
	}
	return false
}

// sendToMirrorFn is sendToMirror; replaceable in tests.
var (
	sendToMirrorFn  = sendToMirror
	pipeRetryDelays = ccpipe.PipeOpenRetryDelays
	pipeRetrySleep  = time.Sleep
)

// send is _grok_mesh_send: one message to a peer's mirror, as Claude Code sends it.
func (c *launchCell) send(to, text string) (string, bool) {
	own, err := c.ownSocket()
	if err != nil {
		return fmtText(TextGrokFailed, "why", pyErrClass(err)), true
	}
	p, ok := c.peers()[to]
	if !ok {
		if c.hasDeadPeer(to) {
			return fmtText(TextGrokUnreachable, "to", meshClean(to, 64)), true
		}
		return fmtText(TextGrokNoPeer, "to", meshClean(to, 64)), true
	}
	fr, err := ccproto.NativeFrame(own, c.name, "prompting", text, "")
	if err != nil {
		return fmtText(TextGrokFailed, "why", pyErrClass(err)), true
	}
	sessions := filepath.Join(c.overlay, "sessions")
	line := []byte(pyjson.Dumps(fr) + "\n")
	if err := sendToMirrorFn(sessions, p, line); err != nil {
		var sock *ccproto.InboxHanded
		var pipe *ccpipe.Handed
		if errors.As(err, &sock) || errors.As(err, &pipe) { // the frame had started going out
			return fmtText(TextGrokMaybe, "why", pyErrClass(errors.Unwrap(err))), true
		}
		if ccpipe.IsTransientOpenErr(err) {
			lastSock := p.sock
			immediateUsed := false
			for _, delay := range pipeRetryDelays {
				p2, ok2 := c.peers()[to]
				if !ok2 || p2.sock == "" || p2.sock == lastSock || immediateUsed {
					pipeRetrySleep(delay)
					p2, ok2 = c.peers()[to]
				} else {
					immediateUsed = true
				}
				if !ok2 || p2.sock == "" {
					continue
				}
				lastSock = p2.sock
				err = sendToMirrorFn(sessions, p2, line)
				if err == nil {
					return fmtText(TextGrokSent, "to", meshClean(to, 64)), false
				}
				if errors.As(err, &sock) || errors.As(err, &pipe) {
					return fmtText(TextGrokMaybe, "why", pyErrClass(errors.Unwrap(err))), true
				}
				if !ccpipe.IsTransientOpenErr(err) {
					break
				}
			}
		}
		if errors.Is(err, os.ErrNotExist) {
			return fmtText(TextGrokUnreachable, "to", meshClean(to, 64)), true
		}
		if _, alive := c.peers()[to]; !alive {
			return fmtText(TextGrokUnreachable, "to", meshClean(to, 64)), true
		}
		return fmtText(TextGrokFailed, "why", pyErrClass(err)), true
	}
	return fmtText(TextGrokSent, "to", meshClean(to, 64)), false
}

// tool is _cca_launch_tool: one a4sx_mesh tool call in the launched cell.
func (c *launchCell) tool(name string, args map[string]any) (string, bool) {
	lm, _ := c.doc["launch"].(map[string]any)
	mid := strField(lm, "mesh_id")
	var m map[string]any
	meshes, _ := c.doc["meshes"].([]any)
	for _, x := range meshes {
		if r, ok := x.(map[string]any); ok && (m == nil || (mid != "" && strField(r, "mesh_id") == mid)) {
			m = r
		}
	}
	first := func(vals ...string) string {
		for _, v := range vals {
			if v != "" {
				return meshClean(v, 64)
			}
		}
		return ""
	}
	cell := first(strField(lm, "cell"), c.name)
	mesh := first(strField(lm, "mesh_name"), mid, strField(m, "mesh_id"))
	off, _ := c.doc["mesh_off"].(map[string]any)
	why := meshClean(strField(off, "reason"), 200)
	registered, known := m["registered"].(bool)
	unregistered := known && !registered
	_, exited := pyjson.Int(lm["proxy_exit"])
	down := exited || c.run == ""

	var to string
	if name == "send_message" {
		bad, target := checkSendArgs(args)
		if bad != "" {
			return bad, true
		}
		to = target
	}
	if down {
		return fmtText(TextMStatusDown, "cell", cell, "mesh", mesh), name != "status"
	}
	switch name {
	case "send_message":
		return c.send(to, strField(args, "text"))
	case "read_message":
		return TextReadGone, true
	}
	var peers []string
	for p := range c.peers() {
		peers = append(peers, meshClean(p, 64))
	}
	sort.Strings(peers)
	if name == "list_peers" && len(peers) > 0 {
		return strings.Join(peers, "\n"), false
	}
	switch {
	case why != "":
		return fmtText(TextZeroOff, "why", why), name == "status"
	case unregistered:
		return fmtText(TextZeroUnregistered, "mesh", mesh), false
	case name == "status":
		return fmtText(TextMStatusBound, "cell", cell, "mesh", mesh, "n", formatInt(len(peers))), false
	}
	return TextGrokNone, false
}
