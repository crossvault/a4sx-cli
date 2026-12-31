package attachcmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// StartForHook is amdx's _cca_start_proxy: the plugin's session-start hook and its watch start an attached cell's
// ipc-proxy through the very start path `cell attach` uses (startProxy), never a second one. It is what
// ccplugin.StartProxyFunc is set to (cmd/a4sx/cell.go).
//
// A cell `mesh cell stop` stopped stays stopped (until `cell attach`), and an instance id that names no stored cell
// starts nothing. Otherwise startProxy decides: a live proxy of this build is kept; a foreign one (another build or
// version) is replaced only after this build's proxy was probed and passed every refusal (W1c, T1b); the key goes to
// the child as an inherited fd or handle; the child's environment holds no credential; the registry is the cell's
// stored base, else the saved/env base, else PublicDomain. Never blocks for long (start.lock, 3 s start wait, 30 s
// identity bound), never panics, and says nothing on the streams: why a start failed is in the proxy's log.
// Intra-process concurrent calls (e.g. MCP startup revival racing a tool call for another cell) are serialised by
// hookStartMu; across processes start.lock serialises the starts of a cell.
var hookStartMu sync.Mutex

func StartForHook(iid string) {
	StartForHookHarness("", iid, cli.CellAttachHarness)
}

// StartFailed is ccplugin.StartProxyFailed: whether the last start in this process failed for a reason it knows.
func StartFailed() bool {
	hookStartMu.Lock()
	defer hookStartMu.Unlock()
	return last.Why != ""
}

// StartForHookAgy is agyplugin.StartProxyFunc: starts a down attached Antigravity cell's ipc-proxy
// with --harness-kind agy-attach through the same start path as `cell attach`. Never replaces a live
// proxy of another harness (§41.J.1), skips when attachDir differs from ccattach.Root() so a
// split attach dir cannot launch a second proxy or bypass `mesh cell stop`'s stop mark, and refuses
// cells that were not marked for Antigravity (via an agy-attach binding or cells/<iid>.json agy_attach=true).
func StartForHookAgy(attachDir, iid string) {
	if attachDir != "" && !sameFile(attachDir, ccattach.Root()) {
		return
	}
	if !cli.MeshInsIDRE.MatchString(iid) {
		return
	}
	if !isAgyMarkedCell(attachDir, iid) {
		logNoHarnessBinding(attachDir, iid)
		return
	}
	// Record which Antigravity host's env the proxy copies (read by the proxy into cells/<iid>.json).
	prevEnvHost, hadEnvHost := os.LookupEnv(agyattach.EnvHostEnv)
	defer func() {
		if hadEnvHost {
			_ = os.Setenv(agyattach.EnvHostEnv, prevEnvHost)
		} else {
			_ = os.Unsetenv(agyattach.EnvHostEnv)
		}
	}()
	var host agyplugin.HostIdentity
	if h, ok := resolveAgyEnvHost(); ok {
		host = h
		_ = os.Setenv(agyattach.EnvHostEnv, host.Header())
	} else {
		_ = os.Unsetenv(agyattach.EnvHostEnv)
	}
	replaceStaleAgyProxy(iid, agyattach.HasPushEnv(os.Environ()), host, true)
	StartForHookHarness("", iid, cli.AgyAttachHarness)
}

// resolveAgyEnvHost is a test seam for the verified Antigravity ancestor of this process.
var resolveAgyEnvHost = agyplugin.ResolveVerifiedAgyHost

// replaceStaleAgyProxy stops a live agy-attach proxy of this build that agyProxyStale says is stale,
// under attach.lock, so the start that follows replaces it. Never touches another cell's proxy,
// another harness's proxy, a different live Antigravity process's proxy, a foreign build (the start
// path handles that), or (when respectStopMark is true) a stopped cell.
func replaceStaleAgyProxy(iid string, callerHasEnv bool, callerHost agyplugin.HostIdentity, respectStopMark bool) bool {
	defer func() { _ = recover() }()
	d, err := ccattach.Dir()
	if err != nil {
		return false
	}
	hookStartMu.Lock()
	defer hookStartMu.Unlock()
	attachLk, err := ccattach.Lock(d, 2*time.Second)
	if err != nil {
		return false
	}
	defer attachLk.Unlock()
	if respectStopMark && ccattach.StoppedInDir(d, iid) {
		return false
	}
	live := ccattach.ProxyStateInDir(d, iid)
	if live == nil || cli.GetStr(live, "instance_id") != iid || liveHarness(live, iid) != cli.AgyAttachHarness || foreign(live, iid) || !agyProxyStale(live, callerHasEnv, callerHost) {
		return false
	}
	stopForeignInDir(d, live, iid)
	return true
}

// agyProxyStale says whether a live agy-attach proxy state st should be replaced:
//  1. the Antigravity host whose env it copied (env_host_pid/env_host_proc_start) is gone, OR
//  2. it runs without push env (push_env_missing) while this caller has the Antigravity push env
//     AND a verified Antigravity ancestor matching the proxy's live env host (when recorded).
//
// A state without the host fields and with push ready is kept (older proxies behave as before).
func agyProxyStale(st cli.Obj, callerHasEnv bool, callerHost agyplugin.HostIdentity) bool {
	pushMissing := false
	if v, ok := st.Get("push_env_missing"); ok {
		pushMissing, _ = v.(bool)
	}
	var hostPID int
	var hostStart string
	if pv, ok := st.Get("env_host_pid"); ok {
		pid, okPid := intOf(pv)
		start := cli.GetStr(st, "env_host_proc_start")
		if okPid && pid > 0 && start != "" {
			hostPID, hostStart = pid, start
		}
	}
	return agyplugin.ProxyStateStale(pushMissing, hostPID, hostStart, callerHasEnv, callerHost)
}

func logNoHarnessBinding(attachDir, iid string) {
	dir := attachDir
	if dir == "" {
		dir = ccattach.Root()
	}
	if dir == "" {
		return
	}
	b := ccattach.ReadBindings(dir)
	var best cli.Obj
	bestSeq := -1
	for _, kv := range b.Sessions {
		entry, ok := kv.V.(cli.Obj)
		if !ok || cli.GetStr(entry, "instance_id") != iid {
			continue
		}
		seq := 0
		if v, ok := entry.Get("seq"); ok {
			if n, ok := intOf(v); ok {
				seq = n
			}
		}
		if best == nil || seq > bestSeq {
			best, bestSeq = entry, seq
		}
	}
	if best == nil || strings.TrimSpace(cli.GetStr(best, "harness")) != "" {
		return
	}
	name := strings.TrimSpace(cli.GetStr(best, "cell"))
	if name == "" {
		if e := hookEntry(iid); e != nil && strings.TrimSpace(e.Name) != "" {
			name = e.Name
		} else {
			name = iid
		}
	}
	pd := ccattach.ProxyDirOf(dir, iid)
	baseDir := cli.StateHome()
	if attachDir != "" {
		baseDir = filepath.Dir(dir)
	}
	if err := cli.EnsurePrivateDir(pd, baseDir); err != nil {
		return
	}
	logPath := filepath.Join(pd, proxyLogName)
	if lf, err := openLogAppend(logPath); err == nil {
		fmt.Fprintf(lf, "%s %s\n", time.Now().UTC().Format("2006-01-02T15:04:05Z"), fmt.Sprintf(agyplugin.TextAgyBindingNoHarness, name))
		lf.Close()
	}
}

func isAgyMarkedCell(attachDir, iid string) bool {
	if sid, h := latestBound(iid); sid != "" && h == cli.AgyAttachHarness {
		return true
	}
	dir := attachDir
	if dir == "" {
		dir = ccattach.Root()
	}
	if dir == "" {
		return false
	}
	m := ccattach.Read(filepath.Join(dir, "cells", iid+".json"))
	if m == nil || cli.GetStr(m, "instance_id") != iid {
		return false
	}
	v, _ := m.Get("agy_attach")
	b, _ := v.(bool)
	return b
}

// StartForHookHarness starts an attached cell's ipc-proxy with the given --harness-kind under attachDir
// (empty attachDir defaults to ccattach.Dir(); empty harness defaults to cli.CellAttachHarness).
func StartForHookHarness(attachDir, iid, harness string) {
	StartForHookHarnessWithEnv(attachDir, iid, harness, nil)
}

// StartForHookHarnessWithEnv starts an attached cell's ipc-proxy with the given --harness-kind under
// attachDir using a credential-scrubbed child environment (§41.K.4.2).
func StartForHookHarnessWithEnv(attachDir, iid, harness string, env []string) {
	defer func() { _ = recover() }()
	hookStartMu.Lock()
	defer hookStartMu.Unlock()
	last = lastStart{} // only this start's reason counts (StartFailed)
	if !cli.MeshInsIDRE.MatchString(iid) {
		return
	}
	if attachDir != "" {
		if ccattach.StoppedInDir(attachDir, iid) {
			return
		}
	} else if ccattach.Stopped(iid) {
		return
	}
	e := hookEntry(iid)
	if e == nil {
		return
	}
	display := ""
	switch strings.TrimSpace(harness) {
	case cli.ClaudeDesktopHarness, cli.ChatGPTHarness, cli.CodexHarness, cli.CodexCLIHarness, cli.CodexDesktopHarness, cli.OpenCodeHarness, cli.GrokHarness, cli.GrokBuildHarness, cli.CursorHarness:
		display = strings.TrimSpace(harness)
	case cli.MCPAttachHarness, "mcp_attach":
		display = mcpDisplayHarnessForCell(attachDir, iid)
	}
	if len(env) == 0 {
		if h, _, err := normalizeHarnessSpec(harness); err == nil && h == cli.MCPAttachHarness {
			env = proxyEnvForHarnessDisplay(h, display, os.Environ())
		}
	}
	startProxyHarnessAutomatedInDirWithOpts(cli.Streams{Out: io.Discard, Err: io.Discard}, *e, harness, display, attachDir, env)
}

// StartForHookMCPHarness starts a durable mcp-attach cell's ipc-proxy with
// `--harness-kind mcp-attach --harness <harnessDisplay>` and a credential-scrubbed
// environment, respecting the `stopped` sentinel (§41.K.4.2, §41.I.3).
func StartForHookMCPHarness(attachDir, iid, harnessKind, harnessDisplay string, scrubbedEnv []string) {
	defer func() { _ = recover() }()
	if !cli.MeshInsIDRE.MatchString(iid) {
		return
	}
	if attachDir != "" {
		if ccattach.StoppedInDir(attachDir, iid) {
			return
		}
	} else if ccattach.Stopped(iid) {
		return
	}
	e := hookEntry(iid)
	if e == nil {
		return
	}
	h := strings.TrimSpace(harnessKind)
	if h == "" || h == "mcp_attach" {
		h = cli.MCPAttachHarness
	}
	if h != cli.MCPAttachHarness {
		return
	}
	disp := strings.TrimSpace(harnessDisplay)
	if disp == "" {
		disp = mcpDisplayHarnessForCell(attachDir, iid)
	}
	normDisp, ok := normalizeAllowedHarnessDisplay(disp)
	if !ok {
		return
	}
	disp = normDisp
	if len(scrubbedEnv) == 0 {
		scrubbedEnv = proxyEnvForHarnessDisplay(h, disp, os.Environ())
	}
	hookStartMu.Lock()
	defer hookStartMu.Unlock()
	startProxyHarnessAutomatedInDirWithOpts(cli.Streams{Out: io.Discard, Err: io.Discard}, *e, h, disp, attachDir, scrubbedEnv)
}

func mcpDisplayHarnessForCell(attachDir, iid string) string {
	dir := attachDir
	if dir == "" {
		dir = ccattach.Root()
	}
	if dir != "" {
		b := ccattach.ReadBindings(dir)
		bestSID := ""
		bestSeq := -1
		bestHarness := ""
		for _, kv := range b.Sessions {
			entry, ok := kv.V.(cli.Obj)
			if !ok || cli.GetStr(entry, "instance_id") != iid {
				continue
			}
			h := strings.TrimSpace(cli.GetStr(entry, "harness"))
			switch h {
			case cli.ClaudeDesktopHarness, cli.ChatGPTHarness, cli.CodexHarness, cli.CodexCLIHarness, cli.CodexDesktopHarness, cli.OpenCodeHarness, cli.GrokHarness, cli.GrokBuildHarness, cli.CursorHarness:
			default:
				continue
			}
			seq := 0
			if v, ok := entry.Get("seq"); ok {
				if n, ok := intOf(v); ok {
					seq = n
				}
			}
			if bestSID == "" || seq > bestSeq || (seq == bestSeq && kv.K > bestSID) {
				bestSID = kv.K
				bestSeq = seq
				bestHarness = h
			}
		}
		if bestHarness != "" {
			return bestHarness
		}
	}
	return cli.ClaudeDesktopHarness
}

// hookEntry is amdx's _cca_entry: the first stored cell with this instance id, or nil (also when the list can't be
// read).
var hookEntry = func(iid string) *cli.Cell {
	for _, c := range cli.CellsListRW(cli.Streams{Out: io.Discard, Err: io.Discard}, false).Cells {
		if c.InstanceID == iid {
			c := c
			return &c
		}
	}
	return nil
}
