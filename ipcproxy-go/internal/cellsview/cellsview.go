// Package cellsview lists the cells stored on this computer and what can be seen of them, from what a4sx already
// records. It only reads: no start or stop, no write, no lock, no network. What can't be known is "unknown" or empty,
// never a guess, and every word in the result is a fixed code, an id or a time: no path, no text of a conversation.
package cellsview

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	Unknown = "unknown"

	KindWindow     = "window"
	KindAttached   = "attached"
	KindBackground = "background"

	StateRunning         = "running"
	StateStoppedByPerson = "stopped_by_person"
	StateStopped         = "stopped" // it doesn't run, and nothing says who or what ended it
	StateNeedsPerson     = "needs_person"

	ReasonMovedElsewhere      = "moved_elsewhere"
	ReasonClaudeSigninExpired = "claude_signin_expired"
	ReasonClaudeSigninMissing = "claude_signin_missing" // it was never finished

	ReasonUsageLimit     = "usage_limit"      // of its Claude plan; it goes on by itself after the reset
	ReasonWaitsForAnswer = "waits_for_answer" // its Claude Code asks its person something, in its window

	tailMax = 256 << 10 // how much of a conversation's end is looked at
)

// Cell is one stored cell. Times are UTC, RFC 3339 to the second.
type Cell struct {
	InstanceID      string `json:"instance_id"`
	MeshID          string `json:"mesh_id"` // "": a standalone cell
	Name            string `json:"name"`    // another person may have chosen it: only ever shown as text
	Kind            string `json:"kind"`
	Version         string `json:"version"` // of the a4sx that runs it; "": not known
	State           string `json:"state"`
	Reason          string `json:"reason"`
	Since           string `json:"since"`
	SettingsChanged string `json:"settings_changed"` // see settingsChanged
	LastWork        string `json:"last_work"`        // the last answer of its agent that a4sx can find; "": not known
}

// List is what Cells returns. Incomplete: the cell list is there but can't be read, so what only it says is missing.
type List struct {
	Cells      []Cell `json:"cells"`
	Incomplete bool   `json:"incomplete"`
}

// Cells lists the cells stored on this computer.
func Cells() List {
	stored := cli.CellsListRW(cli.Streams{Out: io.Discard, Err: io.Discard}, false).Cells
	_, readable := cli.CellsNamed("")
	v := look()
	out := List{Cells: make([]Cell, 0, len(stored)), Incomplete: !readable}
	for _, c := range stored {
		out.Cells = append(out.Cells, v.cell(c))
	}
	return out
}

// view is what the cells of one call share.
type view struct {
	island   string
	registry bool // the running proxies could be looked up
	rows     map[string]cli.RunningCell
	attach   string
	bindings *ccattach.Bindings
	hosted   map[string]bool // the cells the running agent host serves
}

func look() view {
	v := view{attach: ccattach.Root(), rows: map[string]cli.RunningCell{}, hosted: map[string]bool{}}
	if isl, err := cli.Island(); err == nil && isl != "" {
		v.island = isl
		d, _ := pf.DefaultRegistry(isl)
		ents, err := os.ReadDir(d)
		v.registry = err == nil && len(ents) <= 256 && cli.PrivateDirOK(d) // RunningCells reads 256 at most
	}
	for _, r := range cli.RunningCells() {
		v.rows[r.InstanceID] = r
	}
	v.bindings = ccattach.ReadBindings(v.attach)
	host := ccattach.Read(filepath.Join(cli.StateA4sx(), "agent-host", "status.json"))
	if pid := intOf(host, "pid"); pid > 0 && ccattach.Live(pid, cli.GetStr(host, "pid_start")) {
		open, _ := host.Get("open_iids")
		l, _ := open.([]any)
		for _, x := range l {
			if s, ok := x.(string); ok {
				v.hosted[s] = true
			}
		}
	}
	return v
}

func (v view) cell(c cli.Cell) Cell {
	iid := c.InstanceID
	out := Cell{InstanceID: iid, MeshID: c.MeshID, Name: c.Name, Kind: Unknown, State: Unknown, SettingsChanged: settingsChanged(c),
		LastWork: v.lastWork(c)}
	deploy := filepath.Join(cli.StateA4sx(), "deploy", c.Name) // amdx's _deploy_cell_dir
	deployed := cli.GetStr(ccattach.Read(filepath.Join(deploy, "cell.json")), "instance_id") == iid
	row, running := v.rows[iid]
	proxy := ccattach.ProxyStateInDir(v.attach, iid) // nil unless the process it names runs
	launched, started := v.launchRecord(c)
	last := launch.LoadLastSession(c.Name, iid)
	mark := filepath.Join(ccattach.ProxyDirOf(v.attach, iid), "stopped")

	switch {
	case row.Attached || row.HarnessKind == cli.AgyAttachHarness || proxy != nil:
		out.Kind = KindAttached
	case row.LauncherPid > 0:
		out.Kind = KindWindow
	case v.hosted[iid] || deployed:
		out.Kind = KindBackground
	case !running && v.bound(iid) && last == nil:
		out.Kind = KindAttached
	}

	reason, since, limited := "", "", false
	switch st, at := cli.DeployHeld(c.Name, iid); st {
	case "signin_expired":
		reason, since = ReasonClaudeSigninExpired, stamp(at)
	case "needs_signin":
		reason, since = ReasonClaudeSigninMissing, stamp(at)
	case "limited":
		limited, since = true, stamp(at)
	}

	ownSignin := running && out.Kind == KindBackground && !v.hosted[iid] // else it's that program's own
	switch {
	case ownSignin && reason != "": // its proxy runs on, but the cell only turns messages away
		out.State, out.Reason, out.Since = StateNeedsPerson, reason, since
		return out
	case ownSignin && limited: // once it doesn't run, its record can be older than the reset
		out.State, out.Reason, out.Since = StateRunning, ReasonUsageLimit, since
		return out
	case out.Kind == KindWindow && ccattach.WindowWaits(c.Name, row):
		out.State, out.Reason = StateNeedsPerson, ReasonWaitsForAnswer
		return out
	case running || proxy != nil:
		out.State = StateRunning
		if proxy != nil {
			out.Since = stamp(cli.GetStr(proxy, "started_at"))
			out.Version = version(cli.GetStr(proxy, "version"))
		} else if row.LauncherPid > 0 && row.LauncherPid == launched {
			out.Since = unixStamp(started)
		}
		return out
	case !v.registry || v.hosted[iid] || (launched > 0 && !v.othersLauncher(iid, launched) && cli.Proc(launched) != nil):
		return out // it may be starting, or run without its proxy: nothing here says which
	case deployed && exists(filepath.Join(deploy, "stopped")):
		out.State, out.Since = StateStoppedByPerson, fileTime(filepath.Join(deploy, "stopped"))
	case ccattach.StoppedInDir(v.attach, iid) && !startedAfter(fileTime(mark), last, started):
		out.State, out.Since = StateStoppedByPerson, fileTime(mark)
	default:
		out.State = StateStopped
		if reason != "" {
			out.State, out.Reason, out.Since = StateNeedsPerson, reason, since
		}
	}
	if c.MovedAway != nil {
		out.Reason = ReasonMovedElsewhere
	}
	return out
}

// settingsChanged says whether folder, flags or permission mode differ from the cell's last start. Always Unknown for
// now: no start records them. This is the one place that will ask for that record.
func settingsChanged(cli.Cell) string { return Unknown }

// startedAfter: the cell was started again after the person's stop. A start in a window by the Python a4sx leaves the
// mark of an attached cell's stop where it is.
func startedAfter(stop string, last *launch.LastSessionRecord, started int64) bool {
	return (last != nil && unixStamp(last.Updated) > stop) || unixStamp(started) > stop
}

func (v view) bound(iid string) bool {
	for _, kv := range v.bindings.Sessions {
		if b, _ := kv.V.(cli.Obj); cli.GetStr(b, "instance_id") == iid {
			return true
		}
	}
	return false
}

// launchRecord is what the last start under the cell's name left: its process and when. The name can be another
// cell's too (one of another mesh).
func (v view) launchRecord(c cli.Cell) (pid int, started int64) {
	if v.island == "" {
		return 0, 0
	}
	_, info := launch.LaunchLockPaths(c.Name, v.island)
	o := ccattach.Read(info)
	return intOf(o, "pid"), int64(intOf(o, "started"))
}

// othersLauncher: this start is the one of another cell that runs.
func (v view) othersLauncher(iid string, pid int) bool {
	for id, r := range v.rows {
		if id != iid && r.LauncherPid == pid {
			return true
		}
	}
	return false
}

// lastWork is the time of the newest answer in the conversations recorded for the cell: its own last one, and those of
// the chats it is attached to, there only since it was.
func (v view) lastWork(c cli.Cell) string {
	var last time.Time
	add := func(t time.Time) {
		if t.After(last) {
			last = t
		}
	}
	if s := launch.LoadLastSession(c.Name, c.InstanceID); s != nil {
		add(lastAnswer(launch.CellTranscript(filepath.Join(cli.StateA4sx(), "harness", c.Name, "claude"), s.SessionID, s.Cwd)))
	}
	for _, kv := range v.bindings.Sessions {
		b, _ := kv.V.(cli.Obj)
		h := cli.GetStr(b, "harness")
		if cli.GetStr(b, "instance_id") != c.InstanceID || (h != "" && h != cli.CellAttachHarness) {
			continue
		}
		since, err := time.Parse(time.RFC3339, cli.GetStr(b, "bound_at"))
		if err != nil {
			continue
		}
		if t := lastAnswer(launch.CellTranscript(launch.UserClaudeDir(), kv.K, cli.GetStr(b, "cwd"))); !t.Before(since) {
			add(t)
		}
	}
	if last.IsZero() || last.After(time.Now().Add(time.Minute)) {
		return ""
	}
	return last.UTC().Format(time.RFC3339)
}

// lastAnswer is the time of the agent's last answer in a transcript's end. The file's own time isn't used: continuing
// a conversation changes it without any work.
func lastAnswer(path string) (last time.Time) {
	if path == "" {
		return
	}
	f, err := pf.OpenRegularRead(path)
	if err != nil {
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return
	}
	b, err := io.ReadAll(io.NewSectionReader(f, max(0, fi.Size()-tailMax), tailMax))
	if err != nil {
		return
	}
	for _, line := range bytes.Split(b, []byte("\n")) {
		var e struct {
			Type      string    `json:"type"`
			Timestamp time.Time `json:"timestamp"`
			APIError  bool      `json:"isApiErrorMessage"`
		}
		if json.Unmarshal(line, &e) == nil && e.Type == "assistant" && !e.APIError && e.Timestamp.After(last) {
			last = e.Timestamp
		}
	}
	return
}

var versionRE = regexp.MustCompile(`^[0-9][0-9A-Za-z.+-]{0,47}$`)

func version(s string) string {
	if versionRE.MatchString(s) {
		return s
	}
	return ""
}

// stamp is a recorded time in this package's form, "" when it isn't one.
func stamp(s string) string {
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func unixStamp(s int64) string {
	if s <= 0 {
		return ""
	}
	return time.Unix(s, 0).UTC().Format(time.RFC3339)
}

func exists(path string) bool { _, err := os.Lstat(path); return err == nil }

func fileTime(path string) string {
	fi, err := os.Lstat(path)
	if err != nil {
		return ""
	}
	return fi.ModTime().UTC().Format(time.RFC3339)
}

func intOf(o cli.Obj, key string) int {
	v, _ := o.Get(key)
	n, ok := v.(interface{ Int64() (int64, error) })
	if !ok {
		return 0
	}
	i, _ := n.Int64()
	return int(i)
}
