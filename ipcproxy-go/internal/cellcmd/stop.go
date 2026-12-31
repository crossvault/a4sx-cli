package cellcmd

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cdplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const stopWait = 15 * time.Second // amdx's MESH_CELL_STOP_WAIT_S

var (
	ipcNameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,47}$`)
	markStartRE = regexp.MustCompile(`^[0-9]{1,40}$`)
)

// MeshCellStop is `mesh cell stop NAME [--mesh MESH_ID]` (amdx's cmd_mesh_cell_stop): stop a cell running on this
// host by signalling exactly its verified launch (POSIX), its verified harness after a stop mark (Windows), an
// attached cell's verified proxy, or by asking the agent host that runs it. Never a pattern kill.
func MeshCellStop(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{Prog: cli.Prog + " mesh cell stop", Vals: []string{"--mesh"}, Pos: []string{"name"}},
		argv)
	if err != nil {
		return 0, err
	}
	c, err := pick(s, *a.P("name"), a.Val("--mesh"))
	if err != nil {
		return 0, err
	}
	if run := inAgentHost(c); run != nil {
		return stopViaHost(s, c, run)
	}
	targets, notRunning, err := stopTargets(c)
	if err != nil {
		// C3(d) (#3502 r2): ONLY when nothing is running (notRunning == true) and the cell
		// is bound to a harness that ALREADY has an explicit user start command on develop
		// to clear `stopped` (claude-attach, agy-attach, claude-desktop), write the `stopped`
		// sentinel under attach.lock. Harnesses whose explicit attach/start CLI lands in A1-A4
		// (codex-cli, codex-desktop, grok-build, cursor) plus opencode and generic mcp-attach
		// MUST NOT receive an un-clearable sentinel yet.
		if notRunning {
			if h, bound := boundCellHarness(c.InstanceID); bound && harnessHasUserStartToClearStopped(h) {
				if lerr := setStopMarkLocked(c.InstanceID, true); lerr != nil {
					return 0, lerr
				}
				s.Println(stopAttachedText(c.Name, cli.RunningCell{Attached: true, HarnessKind: h}))
				return 0, nil
			}
		}
		return 0, err
	}
	if len(targets) > 1 {
		return stopAttachedAll(s, c, targets)
	}
	t := targets[0]
	if isAttachedTarget(t) {
		return stopAttached(s, c, t)
	}
	if t.Orphan {
		return stopOrphan(s, c, t)
	}
	return stopSignal(s, c, t, cli.Win())
}

// pick is amdx's _mesh_cell_pick over _mesh_cells_list() (read, and rewritten when it changed, before the name is
// checked: Python evaluates the argument first).
func pick(s cli.Streams, name string, mesh *string) (cli.Cell, error) {
	lst, err := cli.CellsList(s)
	if err != nil {
		return cli.Cell{}, err
	}
	return pickFrom(lst.Cells, name, mesh)
}

func pickFrom(cells []cli.Cell, name string, mesh *string) (cli.Cell, error) {
	name, mesh, fromAt, err := cli.SplitCellAtMeshOpt(name, mesh)
	if err != nil {
		return cli.Cell{}, err
	}
	if !cli.MeshCellNameRE.MatchString(name) {
		return cli.Cell{}, cli.Exit(fmt.Sprintf(cli.PickNotCellNameText, cli.Prog, cli.PyRepr(cli.Clean(name, 64)), cli.Prog))
	}
	meshStr := ""
	if mesh != nil {
		meshStr = *mesh
	}
	if !cli.ValidMeshSelector(cells, meshStr, fromAt) {
		return cli.Cell{}, cli.Exit(fmt.Sprintf(cli.PickBadMeshText, cli.Prog, cli.Prog))
	}
	var rows []cli.Cell
	for _, c := range cells {
		if c.Name == name && cli.CellMatchesMesh(c, meshStr) {
			rows = append(rows, c)
		}
	}
	if len(rows) == 0 {
		return cli.Cell{}, cli.Exit(fmt.Sprintf(cli.PickNoneText, cli.Prog, name, cli.Prog))
	}
	if len(rows) > 1 {
		var ids []string
		for _, r := range rows {
			m := r.MeshID
			if m == "" {
				m = "standalone"
			}
			ids = append(ids, m)
		}
		return cli.Cell{}, cli.Exit(fmt.Sprintf(cli.AttachSeveralNamedText, cli.Prog, name) + strings.Join(ids, ", "))
	}
	return rows[0], nil
}

func refuse(text string) error { return cli.Exit(cli.Prog + ": " + text) }

func isAttachedTarget(r cli.RunningCell) bool {
	if r.Attached {
		return true
	}
	if r.Why != "" {
		return false
	}
	switch r.HarnessKind {
	case cli.AgyAttachHarness,
		cli.CellAttachHarness,
		cli.MCPAttachHarness,
		"mcp_attach",
		cli.ClaudeDesktopHarness,
		cli.ChatGPTHarness,
		cli.CodexHarness,
		cli.CodexCLIHarness,
		cli.CodexDesktopHarness,
		cli.OpenCodeHarness,
		cli.GrokHarness,
		cli.GrokBuildHarness,
		cli.CursorHarness:
		return true
	default:
		return false
	}
}

// stopTargets returns the verified target(s) of c running here.
// When multiple attached proxies owned by the current user match c.InstanceID, all of them
// are returned so `mesh cell stop` stops every one of our proxies and sets `stopped` under
// attach.lock; if ANY matching process is unverified or not an attached proxy, it refuses.
// The bool return is true ONLY when zero processes match c.InstanceID (not running).
func stopTargets(c cli.Cell) ([]cli.RunningCell, bool, error) {
	var rows []cli.RunningCell
	for _, r := range cli.RunningCells() {
		if r.InstanceID == c.InstanceID {
			rows = append(rows, r)
		}
	}
	if len(rows) == 0 {
		return nil, true, refuse(cli.Format(cli.MeshTextStopNotRunning, "prog", cli.Prog, "name", c.Name))
	}
	if len(rows) > 1 {
		allMineAttached := true
		for _, r := range rows {
			if !isAttachedTarget(r) {
				allMineAttached = false
				break
			}
		}
		if allMineAttached {
			return rows, false, nil
		}
		var pids []string
		for _, r := range rows {
			pids = append(pids, strconv.Itoa(r.ProxyPid))
		}
		return nil, false, refuse(cli.Format(cli.MeshTextStopSeveral, "name", c.Name, "pids", strings.Join(pids, ", ")))
	}
	r := rows[0]
	if isAttachedTarget(r) {
		return []cli.RunningCell{r}, false, nil
	}
	if r.LauncherPid == 0 && !r.Orphan {
		return nil, false, refuse(cli.Format(cli.MeshTextStopUnverified, "prog", cli.Prog, "name", c.Name, "why", r.Why))
	}
	return []cli.RunningCell{r}, false, nil
}

// boundCellHarness reports whether iid currently has a binding in bindings.json
// and returns its harness string (empty if legacy claude-attach).
func boundCellHarness(iid string) (string, bool) {
	if !cli.MeshInsIDRE.MatchString(iid) {
		return "", false
	}
	_, b := ccattach.NewestBinding(ccattach.ReadBindings(ccattach.Root()).Sessions, iid)
	return cli.GetStr(b, "harness"), b != nil
}

// setStopMarkLocked acquires attach.lock before mutating the cell's `stopped` sentinel
// so automated proxy starts (attachcmd/proxy.go) and `mesh cell stop` are mutually exclusive.
// Returns an error if attach.lock cannot be acquired (never writes unlocked).
func setStopMarkLocked(iid string, on bool) error {
	d, err := ccattach.Dir()
	if err != nil {
		return err
	}
	lk, err := ccattach.Lock(d, 2*time.Second)
	if err != nil {
		return err
	}
	defer lk.Unlock()
	ccattach.StopMarkInDir(d, iid, on)
	return nil
}

// harnessHasUserStartToClearStopped reports whether harness has an explicit user start
// command on develop that clears the `stopped` sentinel (#3502 r2 C3(d)):
//   - "" / claude-attach: `a4sx cell attach`
//   - agy-attach: `a4sx cell attach --harness agy-attach`
//   - claude-desktop: `a4sx cell attach --harness claude-desktop`
//
// Harnesses without a user start CLI on develop yet — codex-cli (A1 attach PR),
// codex-desktop (A2 attach PR), grok-build (A3 attach PR), cursor (A4 attach PR),
// plus opencode and generic un-identified mcp-attach — return false so `mesh cell stop`
// never writes an un-clearable `stopped` sentinel.
func harnessHasUserStartToClearStopped(harness string) bool {
	switch strings.TrimSpace(harness) {
	case "", cli.CellAttachHarness, cli.AgyAttachHarness, cli.ClaudeDesktopHarness,
		cli.OpenCodeHarness, cli.CursorHarness, cli.CodexHarness, cli.CodexCLIHarness,
		cli.CodexDesktopHarness, cli.ChatGPTHarness, cli.GrokHarness, cli.GrokBuildHarness:
		return true
	default:
		return false
	}
}

func runningTargetClearsStoppedOnUserStart(t cli.RunningCell) bool {
	switch strings.TrimSpace(t.HarnessKind) {
	case "", cli.CellAttachHarness, cli.AgyAttachHarness, cli.ClaudeDesktopHarness,
		cli.OpenCodeHarness, cli.CursorHarness, cli.CodexHarness, cli.CodexCLIHarness,
		cli.CodexDesktopHarness, cli.ChatGPTHarness, cli.GrokHarness, cli.GrokBuildHarness:
		return true
	case cli.MCPAttachHarness, "mcp_attach":
		return harnessHasUserStartToClearStopped(t.HarnessDisplay) && strings.TrimSpace(t.HarnessDisplay) != ""
	default:
		return false
	}
}

// stopAttached is amdx's _mesh_cell_stop_attached: write the stopped mark first (under
// attach.lock, ONLY for harnesses that have an explicit user start command on develop to
// clear it per #3502 r2 C3(d)), then signal exactly the proxy's verified pid.
// A proxy told to stop sends what still waits (up to 5 s) and tells its session about the rest: it has this long (a
// var: tests shorten it).
var stopGrace = 8 * time.Second

// endProxy ends exactly the verified proxy; "" or why not. POSIX: SIGTERM, its clean shutdown. Windows has no such
// signal, only TerminateProcess, and messages still on their way were lost without a word: there the proxy is asked
// over its own endpoint first, and ended hard only if it can't be asked (an older one) or isn't gone after stopGrace.
func endProxy(iid string, pid int, start string) string {
	if cli.Win() && askShutdown(iid, pid, start) {
		for end := time.Now().Add(stopGrace); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if p := cli.Proc(pid); p == nil || p.Start != start {
				return ""
			}
		}
		if e := cli.SignalVerified(pid, start); e != "" {
			if p := cli.Proc(pid); p != nil && p.Start == start {
				return e
			}
		}
		return ""
	}
	return cli.SignalVerified(pid, start)
}

// askShutdown: the cell's state file names exactly this process, and it said yes to POST /v1/shutdown.
func askShutdown(iid string, pid int, start string) bool {
	d, err := ccattach.Dir()
	if err != nil || start == "" {
		return false
	}
	st := ccattach.ProxyStateInDir(d, iid)
	if st == nil || cli.GetStr(st, "proc_start") != start {
		return false
	}
	if v, _ := st.Get("pid"); fmt.Sprint(v) != strconv.Itoa(pid) {
		return false
	}
	code, _, _, err := ccattach.HTTP(st, http.MethodPost, "/v1/shutdown", nil, nil, 2*time.Second)
	return err == nil && code == http.StatusOK
}

func stopAttached(s cli.Streams, c cli.Cell, t cli.RunningCell) (int, error) {
	writeStopMark := runningTargetClearsStoppedOnUserStart(t)
	if writeStopMark {
		if err := setStopMarkLocked(c.InstanceID, true); err != nil {
			return 0, err
		}
	}
	if e := endProxy(c.InstanceID, t.ProxyPid, t.ProxyStart); e != "" {
		if writeStopMark {
			_ = setStopMarkLocked(c.InstanceID, false)
		}
		return 0, refuse(cli.Format(cli.MeshTextStopFailed, "name", c.Name, "pid", strconv.Itoa(t.ProxyPid), "err", e))
	}
	end := time.Now().Add(stopWait)
	for time.Now().Before(end) {
		if p := cli.Proc(t.ProxyPid); p == nil || p.Start != t.ProxyStart {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	s.Println(stopAttachedText(c.Name, t))
	return 0, nil
}

func stopAttachedAll(s cli.Streams, c cli.Cell, targets []cli.RunningCell) (int, error) {
	writeStopMark := false
	for _, t := range targets {
		if runningTargetClearsStoppedOnUserStart(t) {
			writeStopMark = true
			break
		}
	}
	if writeStopMark {
		if err := setStopMarkLocked(c.InstanceID, true); err != nil {
			return 0, err
		}
	}
	var firstErr error
	signaledAny := false
	for _, t := range targets {
		if e := endProxy(c.InstanceID, t.ProxyPid, t.ProxyStart); e != "" {
			// If this proxy already exited before we signaled it, continue stopping the rest.
			if p := cli.Proc(t.ProxyPid); p == nil || p.Start != t.ProxyStart {
				continue
			}
			if firstErr == nil {
				firstErr = refuse(cli.Format(cli.MeshTextStopFailed, "name", c.Name, "pid", strconv.Itoa(t.ProxyPid), "err", e))
			}
			continue
		}
		signaledAny = true
	}
	if !signaledAny && firstErr != nil {
		if writeStopMark {
			_ = setStopMarkLocked(c.InstanceID, false)
		}
		return 0, firstErr
	}
	end := time.Now().Add(stopWait)
	for time.Now().Before(end) {
		anyAlive := false
		for _, t := range targets {
			if p := cli.Proc(t.ProxyPid); p != nil && p.Start == t.ProxyStart {
				anyAlive = true
				break
			}
		}
		if !anyAlive {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if firstErr != nil {
		return 0, firstErr
	}
	s.Println(stopAttachedText(c.Name, targets[0]))
	return 0, nil
}

func stopAttachedText(name string, t cli.RunningCell) string {
	switch t.HarnessKind {
	case cli.AgyAttachHarness:
		return cli.Format(agyplugin.TextAgyStopAttached, "name", name, "prog", cli.NativeCmd())
	case cli.ClaudeDesktopHarness:
		return cli.Format(cdplugin.TextCDStopAttached, "name", name, "prog", cli.Prog)
	case cli.MCPAttachHarness, "mcp_attach":
		switch strings.TrimSpace(t.HarnessDisplay) {
		case cli.OpenCodeHarness, cli.ChatGPTHarness, cli.CodexHarness, cli.CodexCLIHarness, cli.CodexDesktopHarness, cli.GrokHarness, cli.GrokBuildHarness, cli.CursorHarness:
			return cli.Format(cli.MeshTextStopDone, "name", name)
		default:
			return cli.Format(cdplugin.TextCDStopAttached, "name", name, "prog", cli.Prog)
		}
	case cli.OpenCodeHarness, cli.ChatGPTHarness, cli.CodexHarness, cli.CodexCLIHarness, cli.CodexDesktopHarness, cli.GrokHarness, cli.GrokBuildHarness, cli.CursorHarness:
		return cli.Format(cli.MeshTextStopDone, "name", name)
	default:
		return cli.Format(cli.CellAttachTextStopAttached, "name", name, "prog", cli.Prog)
	}
}

// stopOrphan stops the a4sx of a cell whose launch is gone: exactly the verified proxy, then waits for its end.
func stopOrphan(s cli.Streams, c cli.Cell, t cli.RunningCell) (int, error) {
	pid := strconv.Itoa(t.ProxyPid)
	if e := endProxy(c.InstanceID, t.ProxyPid, t.ProxyStart); e != "" {
		return 0, refuse(cli.Format(cli.MeshTextStopFailed, "name", c.Name, "pid", pid, "err", e))
	}
	for end := time.Now().Add(stopWait); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if p := cli.Proc(t.ProxyPid); p == nil || p.Start != t.ProxyStart {
			s.Println(cli.Format(cli.MeshTextStopDone, "name", c.Name))
			return 0, nil
		}
	}
	s.Eprintln(cli.Prog + ": " + cli.Format(cli.MeshTextStopStill, "prog", cli.Prog, "name", c.Name, "pid", pid,
		"s", strconv.Itoa(int(stopWait/time.Second))))
	return 1, nil
}

// stopSignal is amdx's _mesh_cell_stop_signal: signal the verified launch t (Windows: its verified harness, after
// the stop mark), then wait for the launch to end.
func stopSignal(s cli.Streams, c cli.Cell, t cli.RunningCell, win bool) (int, error) {
	pid := t.LauncherPid
	if win {
		hp := t.HarnessPid
		var h *cli.ProcFacts
		if hp != 0 {
			h = cli.Proc(hp)
		}
		launch := cli.Proc(pid)
		if h == nil || launch == nil || h.PPid != pid || !h.Mine || launch.Start != t.LauncherStart ||
			!cli.StartedAfter(h.Start, launch.Start) {
			return 0, refuse(cli.Format(cli.MeshTextStopUnverified, "prog", cli.Prog, "name", c.Name,
				"why", cli.StopHarnessUnconfirmedText))
		}
		mark := stopMarkWrite(c, t)
		if e := cli.SignalVerified(hp, h.Start); e != "" {
			stopMarkDrop(mark)
			return 0, refuse(cli.Format(cli.MeshTextStopFailed, "name", c.Name, "pid", strconv.Itoa(hp), "err", e))
		}
		s.Println(cli.Format(cli.MeshTextStopSentWin, "name", c.Name, "hpid", strconv.Itoa(hp), "pid", strconv.Itoa(pid)))
	} else {
		return stopSignalPlatformPOSIX(s, c, t)
	}
	end := time.Now().Add(stopWait)
	for time.Now().Before(end) {
		if p := cli.Proc(pid); p == nil || p.Start != t.LauncherStart {
			s.Println(cli.Format(cli.MeshTextStopDone, "name", c.Name))
			return 0, nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	s.Eprintln(cli.Prog + ": " + cli.Format(cli.MeshTextStopStill, "prog", cli.Prog, "name", c.Name,
		"pid", strconv.Itoa(pid), "s", strconv.Itoa(int(stopWait/time.Second))))
	return 1, nil
}

// stopMarkPath is amdx's _mesh_cell_stop_mark_path: "" when the dir, pid or start can't name a file.
func stopMarkPath(dir string, pid int, start string) string {
	if dir == "" || pid <= 0 || !markStartRE.MatchString(start) {
		return ""
	}
	return filepath.Join(dir, cli.Format(cli.MeshCellStopMark, "pid", strconv.Itoa(pid), "start", start))
}

// stopMarkWrite is amdx's _mesh_cell_stop_mark_write: the mark for exactly the launch t, in the state dir the
// launch itself uses (its proxy's --state), created new and private; its path, or "" when none was written.
func stopMarkWrite(c cli.Cell, t cli.RunningCell) string {
	d := t.StateDir
	if d == "" {
		for _, n := range []string{t.Name, c.Name} {
			if ipcNameRE.MatchString(n) {
				d = filepath.Join(cli.StateHome(), cli.BrandSlug, "agents", n, "state")
				break
			}
		}
	}
	path := stopMarkPath(d, t.LauncherPid, t.LauncherStart)
	if path == "" {
		return ""
	}
	f, err := createExcl(path)
	if err != nil {
		return ""
	}
	_, _ = fmt.Fprintf(f, `{"v": 1, "by": %d, "at": %d}`, os.Getpid(), time.Now().Unix())
	f.Close()
	return path
}

func stopMarkDrop(path string) {
	if path != "" {
		_ = os.Remove(path)
	}
}

// stopViaHost is amdx's _mesh_cell_stop_via_host: ask the agent host that runs c to end it, then wait.
func stopViaHost(s cli.Streams, c cli.Cell, run cli.Obj) (int, error) {
	pidv, fp := get(run, "pid"), get(run, "token_fp")
	pid := pyStr(pidv)
	sr, ok := pyInt(get(run, "stop_request"))
	if !truthy(fp) || !ok || sr < 2 {
		return 0, refuse(cli.Format(cli.MeshTextStopHostOld, "name", c.Name, "pid", pid))
	}
	_ = os.Remove(ahPath(ahCellStop))
	doc := cli.Obj{{K: "v", V: 1}, {K: "pid", V: pidv}, {K: "token_fp", V: fp}, {K: "cell", V: c.InstanceID},
		{K: "at", V: ahpNow()}}
	if err := ahWritePrivate(ahCellStop, []byte(cli.DumpsPy(doc, 1)+"\n"), s.Err); err != nil {
		return 0, refuse(cli.Format(cli.MeshTextStopHostWrite, "name", c.Name, "pid", pid,
			"dir", cli.Tilde(filepath.Dir(ahPath(ahCellStop))), "why", plainOSErr(err, 200)))
	}
	s.Println(cli.Format(cli.MeshTextStopHostAsked, "name", c.Name, "pid", pid))
	end := time.Now().Add(hostStopWait)
	for time.Now().Before(end) {
		if inAgentHost(c) == nil {
			s.Println(cli.Format(cli.MeshTextStopDone, "name", c.Name))
			return 0, nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	s.Eprintln(cli.Prog + ": " + cli.Format(cli.MeshTextStopHostSlow, "name", c.Name, "pid", pid,
		"s", strconv.Itoa(int(hostStopWait/time.Second))))
	return 1, nil
}
