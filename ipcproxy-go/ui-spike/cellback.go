package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// How a stored cell of this computer comes back. It only reads a4sx's own files, so it's the same on every system, and
// needs no part of "Open again after a restart". The words are in assets/app.js (cellBackText).

// Where a cell's chat runs.
const (
	backTerminal = "terminal" // `a4sx launch` started it
	backChat     = "chat"     // a Claude Code chat that the cell is attached to
	backProgram  = "program"  // a chat in another program
)

// CellBack is what brings one cell back. State is that of its chat: "open", "closed" or "unknown".
type CellBack struct {
	Cell    string `json:"cell"`
	Name    string `json:"name"`
	MeshID  string `json:"mesh_id,omitempty"`
	Kind    string `json:"kind"`
	App     string `json:"app"` // with backProgram: its harness kind
	State   string `json:"state"`
	Stopped bool   `json:"stopped"`
	Running bool   `json:"running"` // its connection
	Folder  string `json:"folder"`  // where to type Command; "" when it isn't known or not there
	// Command is "" when a4sx doesn't know it. With backTerminal: which program ran there last isn't known.
	Command                string `json:"command"`
	Connect                bool   `json:"connect"` // "Connect again" does something, and a chat is there to be connected
	CanOpen                bool   `json:"open"`    // the button "Open" (cellopen.go)
	Before                 bool   `json:"before"`  // it was open before the last sign-in, and isn't now (cellsopen.go)
	NeedsMacReducedConsent bool   `json:"needs_mac_reduced_consent,omitempty"`

	mesh string // set when another cell has the same name
	home string // its mesh, always
}

const (
	chatOpen    = "open"
	chatClosed  = "closed"
	chatUnknown = "unknown"
)

// claudeChatID is the only form Claude Code gives its chats and takes after --resume.
var claudeChatID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// cellsBack looks everything up fresh. programOpen says whether a desktop program runs here, and whether that is known.
func cellsBack(programOpen func(kind string) (open, known bool)) []CellBack {
	return cellsBackInDir(programOpen, status.A4SX())
}

func cellsBackInDir(programOpen func(kind string) (open, known bool), prefsDir string) []CellBack {
	out := []CellBack{}
	names, ids := map[string]int{}, []string{}
	for _, c := range cli.CellsListRW(cli.Streams{Out: io.Discard, Err: io.Discard}, false).Cells {
		if !c.Duplicate && c.MovedAway == nil {
			ids = append(ids, c.InstanceID)
			names[c.Name]++
		}
	}
	root := ccattach.Root()
	sessions, bindings := ccattach.ReadSessions(root), ccattach.ReadBindings(root)
	for _, c := range againCells(ids) {
		b := CellBack{Cell: c.ID, Name: c.Name, Kind: backTerminal, home: c.MeshID, Stopped: c.Stopped, Running: ccattach.ProxyStateInDir(root, c.ID) != nil}
		if names[c.Name] > 1 {
			b.mesh = c.MeshID
		}
		sid, bound := ccattach.NewestBinding(bindings.Sessions, c.ID)
		if bound == nil {
			b.State = backState(launch.Running(c.Name))
			if c.Claude { // the command starts Claude Code
				b.Folder, b.Command = backFolder(c.Folder), launchCommandForOS(c, names[c.Name] > 1, runtime.GOOS, prefsDir)
				if isMacMeshCell(runtime.GOOS, c.MeshID) && !hasMacReducedIsolationConsentInDir(prefsDir, c.MeshID, c.Name) {
					b.NeedsMacReducedConsent = true
					b.MeshID = c.MeshID
				}
			}
			out = append(out, b)
			continue
		}
		if running, _ := launch.Running(c.Name); running { // it was launched since: what it was attached to doesn't count now
			b.State = chatOpen
			out = append(out, b)
			continue
		}
		kind := cli.GetStr(bound, "harness")
		b.State = chatClosed
		if chatIsOpen(sessions, bindings, c.ID) {
			b.State = chatOpen
		}
		if kind == "" || kind == cli.CellAttachHarness {
			b.Kind = backChat
			if cwd := cli.GetStr(bound, "cwd"); claudeChatID.MatchString(sid) && launch.ChatThere(sid, cwd) {
				if b.Folder = backFolder(cwd); b.Folder != "" {
					b.Command = "claude --resume " + sid
				}
			}
		} else {
			b.Kind, b.App = backProgram, kind
			if b.State != chatOpen {
				b.State = backState(programOpen(kind))
			}
		}
		if b.Stopped {
			b.Folder, b.Command = "", attachCommand(c.Name, b.mesh)
		}
		b.Connect = b.State == chatOpen && !b.Running && c.MeshID != ""
		out = append(out, b)
	}
	return out
}

func backState(open, known bool) string {
	switch {
	case open:
		return chatOpen
	case known:
		return chatClosed
	}
	return chatUnknown
}

// chatIsOpen reports whether a running program is in the chat of this cell now: a program that has gone on to another chat
// isn't.
func chatIsOpen(s *ccattach.Sessions, b *ccattach.Bindings, id string) bool {
	for _, r := range s.Regs {
		h := &ccattach.Host{Pid: ccattach.RegPid(r), Start: ccattach.RegStart(r)}
		if _, bound := ccattach.Resolve(s, b, h); cli.GetStr(bound, "instance_id") == id && ccattach.Live(h.Pid, h.Start) {
			return true
		}
	}
	return false
}

// backFolder is the folder as it can be shown, or "" when it isn't there: only looked at, never into.
func backFolder(p string) string {
	if p == "" || !launch.FolderThere(p) {
		return ""
	}
	return status.PlainText(p)
}

// The commands need no quotes in any shell: the list only has cells with a name of a-z, 0-9 and "-" (cli.MeshCellNameRE),
// and mesh and chat ids are as plain.
func launchCommand(c againCell, sameName bool) string {
	return launchCommandForOS(c, sameName, runtime.GOOS, status.A4SX())
}

func launchCommandForOS(c againCell, sameName bool, goos, prefsDir string) string {
	args := []string{cli.BrandSlug, "launch", "--cell", c.Name}
	if sameName {
		args = append(args, "--mesh", launch.CellWhere(c.MeshID))
	}
	if c.localLogin() {
		args = append(args, "--local-login")
	}
	if isMacMeshCell(goos, c.MeshID) && hasMacReducedIsolationConsentInDir(prefsDir, c.MeshID, c.Name) {
		args = append(args, macReducedIsolationFlag)
	}
	return strings.Join(args, " ")
}

func attachCommand(name, mesh string) string {
	args := []string{cli.BrandSlug, "cell", "attach", "--as", name}
	if mesh != "" {
		args = append(args, "--mesh", mesh)
	}
	return strings.Join(args, " ")
}

// CellsBack is what the window says about its cells when they aren't open.
func (u *UI) CellsBack() []CellBack {
	if u.cellsBack != nil { // tests
		return u.cellsBack()
	}
	rows := cellsBackInDir(programOpen, u.statePrefsDir())
	u.open.see(rows)
	u.clicks.mark(rows)
	return rows
}

// ConnectAgain starts the connection of a cell whose chat is open. It looks again first: what the window shows can be some
// seconds old, and without the chat there would be a connection that nobody reads.
func (u *UI) ConnectAgain(id string) status.ActionResult {
	for _, b := range u.CellsBack() {
		if b.Cell != id || !b.Connect {
			continue
		}
		res := u.actionRunner().AttachCell(context.Background(), b.Name, b.mesh)
		if res.OK || (res.Cell != "" && !res.Unavailable) {
			u.refresh()
		}
		return res
	}
	return status.ActionResult{Action: "attach", Status: backNotNow}
}

// startable says at each cell that can't be started from here why: "Start selected" keeps to the rule of ConnectAgain, or
// the cell would count as running while nobody reads what it gets. A chat the app can't see goes through.
func (u *UI) startable(targets []status.CellTarget) []status.CellTarget {
	out, rows := append([]status.CellTarget(nil), targets...), u.CellsBack()
	for i := range out {
		mesh := strings.TrimSpace(out[i].MeshID)
		if mesh == "standalone" {
			mesh = ""
		}
		for _, b := range rows {
			if b.Name != strings.TrimSpace(out[i].Name) || b.home != mesh || b.Running {
				continue
			}
			if b.Kind == backTerminal {
				if u.currentGOOS() == "darwin" {
					out[i].StartFn = u.macTerminalStartFn(b, mesh)
				} else {
					out[i].NotNow = "It runs in a terminal. Open it there; the side panel shows how."
				}
			} else if b.State == chatClosed {
				out[i].NotNow = "Its chat isn't open. Open it first."
			}
		}
	}
	return out
}

// backNotNow: nothing was started, and the window says what helps instead.
const backNotNow = "not_now"

// macTerminalHarnessKey determines the harness key for a terminal-launched cell from its
// CellBack record. Returns "" when the program that ran last is unknown (e.g. Command == "").
func macTerminalHarnessKey(b CellBack) string {
	cmd := strings.TrimSpace(b.Command)
	if cmd == "" {
		return ""
	}
	fields := strings.Fields(cmd)
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "--harness" {
			return normalizeSidebarHarnessKey(fields[i+1])
		}
	}
	if app := strings.TrimSpace(b.App); app != "" {
		return normalizeSidebarHarnessKey(app)
	}
	if len(fields) >= 2 && fields[1] == "launch" {
		return "claude"
	}
	return ""
}

// cellLastStartLocalLogin reports whether the cell's recorded last start used --local-login.
func cellLastStartLocalLogin(name, meshID, instanceID string) bool {
	name = strings.TrimSpace(name)
	meshID = strings.TrimSpace(meshID)
	instanceID = strings.TrimSpace(instanceID)
	if name == "" || instanceID == "" {
		return false
	}
	if meshID == launch.StandaloneMeshDir {
		meshID = ""
	}
	c := againCell{ID: instanceID, Name: name, MeshID: meshID}
	c.lastStart()
	return c.localLogin()
}

func macTerminalLocalLogin(b CellBack, mesh string) bool {
	if slices.Contains(strings.Fields(b.Command), "--local-login") {
		return true
	}
	return cellLastStartLocalLogin(b.Name, mesh, b.Cell)
}

// macTerminalStartFn starts a terminal-launched cell on macOS using the same per-cell
// reduced-isolation consent check and terminal launcher as the chat page's Start button.
func (u *UI) macTerminalStartFn(b CellBack, mesh string) func(context.Context) status.ActionResult {
	return func(ctx context.Context) status.ActionResult {
		harnessKey := macTerminalHarnessKey(b)
		if harnessKey == "" {
			return status.ActionResult{
				Action:  "start",
				Cell:    b.Name,
				OK:      false,
				Status:  status.ActionStatusError,
				Summary: status.TextOpenAgainNoProgram,
				Error:   errAgainNoProgram.Error(),
			}
		}
		workDir, noFolder := u.cellStartFolder(harnessKey, b.Folder, b.Name, mesh, b.Cell)
		if noFolder != "" {
			return status.ActionResult{
				Action:  "start",
				Cell:    b.Name,
				OK:      false,
				Status:  status.ActionStatusError,
				Summary: noFolder,
				Error:   errAgainNoFolder.Error(),
			}
		}
		if isMacMeshCell(u.currentGOOS(), mesh) && !u.HasMacReducedIsolationConsent(mesh, b.Name) {
			return status.ActionResult{
				Action:  "start",
				Cell:    b.Name,
				OK:      false,
				Status:  status.ActionStatusError,
				Summary: MacReducedIsolationConsentBody,
				Error:   errMacReducedIsolationRequired.Error(),
			}
		}
		req := SidebarCellExecRequest{
			CellName:   b.Name,
			MeshID:     mesh,
			InstanceID: b.Cell,
			HarnessKey: harnessKey,
			WorkDir:    workDir,
			LocalLogin: harnessKey == "claude" && macTerminalLocalLogin(b, mesh),
		}
		if err := u.execSidebarLaunchCell(ctx, req); err != nil {
			msg := err.Error()
			if errors.Is(err, errSidebarLaunchNotStarted) {
				msg = SidebarLaunchNotStartedErr
			}
			return status.ActionResult{
				Action:  "start",
				Cell:    b.Name,
				OK:      false,
				Status:  status.ActionStatusError,
				Summary: msg,
				Error:   msg,
			}
		}
		u.invalidateSidebarScanCache()
		return status.ActionResult{
			Action:  "start",
			Cell:    b.Name,
			OK:      true,
			Status:  status.ActionStatusOK,
			Summary: fmt.Sprintf("Started %s", b.Name),
		}
	}
}
