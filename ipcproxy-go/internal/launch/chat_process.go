package launch

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// Which process of a start is the chat. Claude Code writes sessions/<its own process number>.json. What a4sx starts can be
// something that starts Claude Code in turn: npm's claude.cmd on Windows, npm's cli-wrapper.cjs, somebody's own script. Then
// that number belongs to a shell or to Node.js, and Claude Code is a process below it.

// ChatUnknown in StartRecord.Chat: a4sx can't tell which conversation ran there last.
const ChatUnknown = "unknown"

const chatLookEvery = 500 * time.Millisecond

// procTable is how the running processes are looked up. Numbers are used again: start tells two with the same one apart,
// and goes up with the time (0: not running, or not known). parent also names the program, by its file without the folder.
type procTable struct {
	parent func(pid int) (int, string)
	start  func(pid int) uint64
}

var systemProcs = procTable{procParent, procStart}

// procStart reads what pf.ProcStart says: a number, or on macOS a time as ps prints it.
func procStart(pid int) uint64 {
	s, err := pf.ProcStart(pid)
	if err != nil {
		return 0
	}
	return startNumber(s)
}

func startNumber(s string) uint64 {
	if n, err := strconv.ParseUint(s, 10, 64); err == nil {
		return n
	}
	if at, err := time.Parse(time.ANSIC, s); err == nil && at.Unix() > 0 {
		return uint64(at.Unix())
	}
	return 0
}

// shells may stand anywhere between a4sx and Claude Code, node only right above it: npm's wrapper starts it without a shell.
// Nothing else may. So what somebody starts inside the chat isn't found: the chat itself is in between.
var shells = []string{"cmd", "powershell", "pwsh", "sh", "bash", "dash", "zsh", "ksh", "fish", "busybox"}

const node = "node"

// startsOthers reports whether pid is a program of these two kinds.
func (p procTable) startsOthers(pid int) bool {
	_, name := p.parent(pid)
	name = strings.TrimSuffix(strings.ToLower(name), ".exe")
	return name == node || slices.Contains(shells, name)
}

// below reports whether pid was begun by root. Each parent has to be there still, and older than its child: else its number
// was used again, and it isn't the parent.
func (p procTable) below(pid, root int, rootStart uint64) bool {
	young := p.start(pid)
	for step := range 16 {
		parent, _ := p.parent(pid)
		_, name := p.parent(parent)
		old := p.start(parent)
		name = strings.TrimSuffix(strings.ToLower(name), ".exe")
		if young == 0 || old > young || !slices.Contains(shells, name) && (step > 0 || name != node) {
			return false
		}
		if parent == root {
			return old == rootStart
		}
		pid, young = parent, old
	}
	return false
}

// freshSessions are the process numbers with a session file from this start.
func freshSessions(overlay string, floor time.Time) []int {
	ents, _ := os.ReadDir(filepath.Join(overlay, "sessions"))
	var out []int
	for _, e := range ents {
		name, ok := strings.CutSuffix(e.Name(), ".json")
		pid, err := strconv.Atoi(name)
		if !ok || err != nil || pid <= 0 || strconv.Itoa(pid) != name {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() && !fi.ModTime().Before(floor) {
			out = append(out, pid)
		}
	}
	return out
}

// findChat looks for the chat below the process that a4sx started, w.pid. One is found, or nothing is known. Called with
// w.mu held.
func (w *SessionWatch) findChat() {
	if w.many || w.pidStart == 0 || time.Since(w.chatLook) < chatLookEvery {
		return
	}
	w.chatLook = time.Now()
	fresh := freshSessions(w.overlay, w.floor)
	if w.chat != 0 && w.procs.start(w.chat) != w.chatStart {
		if w.procs.start(w.pid) != w.pidStart {
			return // the whole start is ending
		}
		if !w.ending { // the shell ends right after the chat: look once more
			w.ending = true
			return
		}
		w.chat, w.sid, w.cwd, w.lastMT = 0, "", "", time.Time{}
	}
	w.ending = false
	if len(fresh) == 0 || len(fresh) == 1 && fresh[0] == w.chat {
		return
	}
	var found []int
	for _, pid := range fresh {
		if pid == w.chat || w.procs.below(pid, w.pid, w.pidStart) {
			found = append(found, pid)
		}
	}
	switch {
	case len(found) > 1:
		w.many, w.chat, w.sid, w.cwd = true, 0, "", ""
	case len(found) == 1 && w.chat == 0:
		w.chat, w.chatStart, w.lastMT = found[0], w.procs.start(found[0]), time.Time{}
	}
}

// MayGoOn reports whether the chat can still run after this end of what a4sx started: that was only a shell or Node.js, it
// ended without an error, and nobody saw the chat (`start /b` in a claude.cmd).
func (w *SessionWatch) MayGoOn(rc int) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return rc == 0 && w.wrapped && w.chat == 0 && w.sid == ""
}

// Known reports whether the conversation of this start is known, also when nobody has typed anything in it yet.
func (w *SessionWatch) Known() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.sid != ""
}

// Untouched reports whether no conversation has been written to since this start: then the last one is still the same.
func (w *SessionWatch) Untouched() bool {
	root := projectsRoot(w.overlay)
	dirs, err := os.ReadDir(root)
	if err != nil {
		return notThere(err)
	}
	for _, d := range dirs {
		files, err := os.ReadDir(filepath.Join(root, d.Name()))
		if err != nil {
			if !d.IsDir() && notThere(err) {
				continue
			}
			return false
		}
		for _, f := range files {
			if !strings.HasSuffix(f.Name(), ".jsonl") {
				continue
			}
			if fi, err := f.Info(); err != nil || !fi.ModTime().Before(w.floor) {
				return false
			}
		}
	}
	return true
}
