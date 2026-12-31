package attachcmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	ipcproxy "github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
)

const (
	attachCap     = "claude_attach"
	agyAttachCap  = "agy_attach"
	mcpAttachCap  = "mcp_attach"
	meshProto     = "a4sx-mesh/0.1"
	startWait     = 3 * time.Second
	alreadyExit   = 17 // ipc_proxy.ATTACH_ALREADY_EXIT: another proxy of the cell holds its run lock
	startMark     = "a4sx-proxy-start"
	startLockName = "start.lock"
	proxyLogName  = "proxy.log"
	claudeDirName = "claude"
	overlayMarker = ".a4sx-overlay"
	hrunMarker    = ".a4sx-hrun"
	proxyBinEnv   = "A4SX_IPC_PROXY_BIN"
	proxyImplEnv  = "A4SX_IPC_PROXY_IMPL"
	proxyBaseName = "a4sx-ipc-proxy"
)

// identityTimeout is _ipc_identity's timeout=30 (a var: tests shorten it); identityWaitDelay bounds the wait for the
// output pipes once the proxy is killed, so a grandchild holding them can't block the start (#3349 N2).
var (
	identityTimeout   = 30 * time.Second
	identityWaitDelay = 2 * time.Second
)

var (
	aidRE     = regexp.MustCompile(`^I[A-Za-z0-9_-]{43}$`)
	shortIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{8}$`)
	ipcNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,47}$`)
	proxyCaps = map[string]cli.Obj{}
)

// lastStart is amdx's _CELL_ATTACH_LAST: why the last proxy start failed ({why, log, old}),
// and whether the app-only UI approval token was passed to the newly spawned proxy.
type lastStart struct {
	Why, Log       string
	Old            bool
	UITokenApplied bool
}

var last lastStart

// A replaced proxy with a message waiting drains it for up to 5 s, then ends its links and files: it is waited for
// this long, and ended hard only after stopGrace (vars: tests shorten them).
var (
	stopForeignWait = 9 * time.Second
	stopGrace       = 8 * time.Second
)

// loadConfig is amdx's _load_config (without its schema check): config.json as an object, nil when there is none.
// A broken file is an error.
func loadConfig() (cli.Obj, error) {
	p := cli.ConfigPath()
	explicit := strings.TrimSpace(os.Getenv(cli.EnvPrefix+"CONFIG")) != ""
	raw, err := cli.ReadRegularText(p, 16<<20)
	if errors.Is(err, os.ErrNotExist) {
		if explicit {
			return nil, fmt.Errorf("%s not found", cli.Tilde(p))
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	v, err := cli.LoadsOrdered([]byte(strings.TrimPrefix(raw, "\ufeff")))
	if err != nil {
		return nil, fmt.Errorf(cli.ConfigNotJSONText, cli.Tilde(p))
	}
	o, _ := v.(cli.Obj)
	return o, nil
}

func cfgSection(cfg cli.Obj, k string) cli.Obj {
	v, _ := cfg.Get(k)
	o, _ := v.(cli.Obj)
	return o
}

// implChoice is the Go CLI's form of amdx's _ipc_impl_choice for an attached cell: the Go ipc-proxy, unless
// A4SX_IPC_PROXY_IMPL or the config says "py" (refused: this build runs only the Go one).
func implChoice(cfg cli.Obj) error {
	v := strings.TrimSpace(os.Getenv(proxyImplEnv))
	src := proxyImplEnv + "=" + v
	if v == "" {
		v = cli.GetStr(cfgSection(cfg, "ipc"), "impl")
		src = "config ipc.impl " + v
	}
	if v == "py" {
		return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.GoImplPyText, src))
	}
	return nil
}

// goProxyPath is the Go ipc-proxy this a4sx starts: A4SX_IPC_PROXY_BIN, else a4sx-ipc-proxy next to this binary.
func goProxyPath() (string, error) {
	if raw := strings.TrimSpace(os.Getenv(proxyBinEnv)); raw != "" {
		p, _ := filepath.Abs(raw)
		return p, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil && resolved != "" {
		exe = resolved
	}
	name := proxyBaseName
	if cli.Win() {
		name += ".exe"
	}
	return filepath.Join(filepath.Dir(exe), name), nil
}

// capabilities is amdx's _mesh_proxy_supports with its cache: the proxy's `mesh-capabilities` answer, or an error.
func capabilities(path string) (cli.Obj, error) {
	if c, ok := proxyCaps[path]; ok {
		return c, nil
	}
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.GoProxyMissingText, cli.Tilde(path)))
	}
	cmd := exec.Command(path, "mesh-capabilities")
	cmd.Env = proxyEnv("")
	hideConsoleWindow(cmd)
	cmd.Stdin = nil
	out, err := runTimeout(cmd, 15*time.Second)
	if err != nil {
		return nil, cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.GoProxyBrokenText, cli.Tilde(path), cli.Clean(err.Error(), 200)))
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	v, err := cli.LoadsOrdered([]byte(lines[len(lines)-1]))
	c, isObj := v.(cli.Obj)
	if err != nil || !isObj {
		return nil, cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.GoProxyBrokenText, cli.Tilde(path), "mesh-capabilities"))
	}
	if cli.GetStr(c, "impl") != "go" { // _ipc_go_proxy: a proxy that doesn't say it is the Go one isn't used
		return nil, cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.GoProxyBrokenText, cli.Tilde(path), cli.CapsNotGoText))
	}
	proxyCaps[path] = c
	return c, nil
}

func capTrue(c cli.Obj, k string) bool {
	v, _ := c.Get(k)
	b, ok := v.(bool)
	return ok && b
}

func capMesh(c cli.Obj) bool {
	v, _ := c.Get("mesh")
	for _, x := range listOf(v) {
		if s, _ := x.(string); s == meshProto {
			return true
		}
	}
	return false
}

func proxyFileHarness(cfg cli.Obj, harness string) (string, error) {
	h, err := normalizeHarness(harness)
	if err != nil {
		return "", err
	}
	if err := implChoice(cfg); err != nil {
		return "", err
	}
	p, err := goProxyPath()
	if err != nil {
		return "", err
	}
	c, err := capabilities(p)
	if err != nil {
		return "", err
	}
	if !capMesh(c) || !capTrue(c, "cell") {
		return "", cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextNoProxyMesh, "prog", cli.Prog))
	}
	if h == cli.AgyAttachHarness {
		if !capTrue(c, agyAttachCap) {
			last.Old = true
			return "", cli.Exit(cli.Prog + ": " + cli.Format(agyplugin.TextAgyProxyOld, "prog", cli.NativeCmd()))
		}
		return p, nil
	}
	if h == cli.MCPAttachHarness {
		if !capTrue(c, mcpAttachCap) {
			last.Old = true
			return "", cli.Exit(cli.Prog + ": " + cli.Format(cli.CellAttachTextProxyOld, "prog", cli.Prog))
		}
		return p, nil
	}
	if !capTrue(c, attachCap) {
		last.Old = true
		return "", cli.Exit(cli.Prog + ": " + cli.Format(cli.CellAttachTextProxyOld, "prog", cli.Prog))
	}
	return p, nil
}

func runTimeout(cmd *exec.Cmd, d time.Duration) ([]byte, error) {
	var out strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			return nil, err
		}
		return []byte(out.String()), nil
	case <-time.After(d):
		_ = cmd.Process.Kill()
		return nil, errors.New("timed out")
	}
}

func sha256File(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func normalizeHarnessSpec(harness string) (string, string, error) {
	switch strings.TrimSpace(harness) {
	case "", cli.CellAttachHarness:
		return cli.CellAttachHarness, "", nil
	case cli.AgyAttachHarness:
		return cli.AgyAttachHarness, "", nil
	case cli.MCPAttachHarness, "mcp_attach":
		return cli.MCPAttachHarness, "", nil
	case cli.OpenCodeHarness, "open-code":
		return cli.MCPAttachHarness, cli.OpenCodeHarness, nil
	case cli.ClaudeDesktopHarness:
		return cli.MCPAttachHarness, cli.ClaudeDesktopHarness, nil
	case cli.ChatGPTHarness, "chatgpt-desktop":
		return cli.MCPAttachHarness, cli.ChatGPTHarness, nil
	case cli.CodexHarness:
		return cli.MCPAttachHarness, cli.CodexHarness, nil
	case cli.CodexCLIHarness:
		return cli.MCPAttachHarness, cli.CodexCLIHarness, nil
	case cli.CodexDesktopHarness:
		return cli.MCPAttachHarness, cli.CodexDesktopHarness, nil
	case cli.GrokHarness, "grok-cli", "grok-desktop":
		return cli.MCPAttachHarness, cli.GrokHarness, nil
	case cli.GrokBuildHarness:
		return cli.MCPAttachHarness, cli.GrokBuildHarness, nil
	case cli.CursorHarness, "cursor-ide":
		return cli.MCPAttachHarness, cli.CursorHarness, nil
	default:
		return "", "", os.ErrInvalid
	}
}

// normalizeAllowedHarnessDisplay validates a non-empty --harness display override against
// the closed harness allowlist (fails closed on unknown values).
func normalizeAllowedHarnessDisplay(display string) (string, bool) {
	switch strings.TrimSpace(display) {
	case cli.AgyAttachHarness:
		return cli.AgyAttachHarness, true
	case cli.CellAttachHarness:
		return cli.CellAttachHarness, true
	case cli.ClaudeDesktopHarness:
		return cli.ClaudeDesktopHarness, true
	case cli.ChatGPTHarness:
		return cli.ChatGPTHarness, true
	case cli.CodexHarness:
		return cli.CodexHarness, true
	case cli.CodexCLIHarness:
		return cli.CodexCLIHarness, true
	case cli.CodexDesktopHarness:
		return cli.CodexDesktopHarness, true
	case cli.OpenCodeHarness:
		return cli.OpenCodeHarness, true
	case cli.GrokHarness:
		return cli.GrokHarness, true
	case cli.GrokBuildHarness:
		return cli.GrokBuildHarness, true
	case cli.CursorHarness:
		return cli.CursorHarness, true
	default:
		return "", false
	}
}

func normalizeHarness(harness string) (string, error) {
	h, _, err := normalizeHarnessSpec(harness)
	return h, err
}

// foreign is amdx's _cell_attach_proxy_foreign for the Go CLI: whether the running proxy of THIS cell (its state
// file st) is another build than this a4sx starts (impl go, from this very binary, its bytes, this version). Never
// true for a proxy that isn't ours or isn't this cell's. Harness is NOT a build property (§41.J.1).
func foreign(st cli.Obj, iid string) bool {
	pv, _ := st.Get("pid")
	pid, ok := intOf(pv)
	if !ok {
		return false
	}
	f := cli.Proc(pid)
	if f == nil || len(f.Argv) == 0 || !f.Mine {
		return false
	}
	if mc, _ := cli.ArgvFlagValue(f.Argv, "--mesh-cell"); mc != iid || f.Start != cli.GetStr(st, "proc_start") {
		return false
	}
	if cli.GetStr(st, "impl") != "go" {
		return true
	}
	want, err := goProxyPath()
	if err != nil {
		return true
	}
	wantReal, _ := filepath.EvalSymlinks(want)
	gotReal, err := filepath.EvalSymlinks(cli.GetStr(st, "exe"))
	sameExe := err == nil && wantReal != "" && sameFile(gotReal, wantReal)
	sameSha := cli.GetStr(st, "exe_sha") != "" && sha256File(wantReal) == cli.GetStr(st, "exe_sha")
	return !(sameExe && sameSha && cli.GetStr(st, "client_version") == cli.Version)
}

// liveHarness reports which attach harness owns a live proxy state file (defaults to claude-attach).
func liveHarness(st cli.Obj, iid string) string {
	if v, _ := st.Get("agy_attach"); v == true {
		return cli.AgyAttachHarness
	}
	if v, _ := st.Get("mcp_attach"); v == true {
		return cli.MCPAttachHarness
	}
	pv, _ := st.Get("pid")
	if pid, ok := intOf(pv); ok {
		if f := cli.Proc(pid); f != nil && f.Mine && f.Start == cli.GetStr(st, "proc_start") {
			if mc, _ := cli.ArgvFlagValue(f.Argv, "--mesh-cell"); mc == iid {
				if hk, has := cli.ArgvFlagValue(f.Argv, "--harness-kind"); has && hk != "" {
					return hk
				}
			}
		}
	}
	return cli.CellAttachHarness
}

func sameFile(a, b string) bool {
	if cli.Win() {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

// liveOurs is amdx's _cell_attach_live_ours.
func liveOurs(iid string) cli.Obj {
	st := ccattach.ProxyState(iid)
	if st != nil && !foreign(st, iid) {
		return st
	}
	return nil
}

// stopForeign is amdx's _cell_attach_stop_foreign: stop that proxy exactly (its pid while it is still the process
// its state file names), then wait up to stopForeignWait for it, and its run lock, to be gone.
func stopForeign(st cli.Obj, iid string) {
	d, err := ccattach.Dir()
	if err != nil {
		d = ""
	}
	stopForeignInDir(d, st, iid)
}

// stillRuns: the cell's live proxy is still the one st names (after a stop: it didn't end in time).
func stillRuns(d string, st cli.Obj, iid string) bool {
	cur := ccattach.ProxyStateInDir(d, iid)
	if cur == nil {
		return false
	}
	a, _ := intOf(mustGet(cur, "pid"))
	b, _ := intOf(mustGet(st, "pid"))
	return a == b && cli.GetStr(cur, "proc_start") == cli.GetStr(st, "proc_start")
}

// failStillRuns is the failed start for a proxy that was told to stop and is still there: it may end any moment, so it
// never counts as the cell's running one.
func failStillRuns(d string, st cli.Obj, e cli.Cell) (int, bool, bool) {
	pid, _ := intOf(mustGet(st, "pid"))
	last.Log = filepath.Join(ccattach.ProxyDirOf(d, e.InstanceID), proxyLogName)
	return fail(last.Log, errors.New(cli.Format(cli.MeshTextStopStill, "prog", cli.Prog, "name", e.Name,
		"pid", itoa(pid), "s", itoa(int(stopForeignWait/time.Second)))))
}

func stopForeignInDir(d string, st cli.Obj, iid string) {
	pv, _ := st.Get("pid")
	pid, _ := intOf(pv)
	start := cli.GetStr(st, "proc_start")
	// Prefer authenticated local HTTP shutdown when supported: triggers graceful Proxy.Shutdown()
	// (clean withdraw + state removal, preserving disk inbox) and works even if TerminateProcess
	// is denied on hardened Windows proxies. Fall back to signalOne immediately on error or after
	// stopGrace if the proxy has not exited.
	graceful := false
	if cli.GetStr(st, "token") != "" {
		if code, _, _, err := ccattach.HTTP(st, http.MethodPost, "/v1/shutdown", nil, nil, 500*time.Millisecond); err == nil && code == http.StatusOK {
			graceful = true
		}
	}
	signaled := false
	if !graceful {
		signalOne(pid, start)
		signaled = true
	}
	end := time.Now().Add(stopForeignWait)
	graceEnd := time.Now().Add(stopGrace)
	for d != "" && ccattach.ProxyStateInDir(d, iid) != nil && time.Now().Before(end) {
		if !signaled && !time.Now().Before(graceEnd) {
			signalOne(pid, start)
			signaled = true
		}
		time.Sleep(20 * time.Millisecond)
	}
	if d == "" {
		return
	}
	lock := filepath.Join(d, "cells", iid+".run.lock")
	for time.Now().Before(end) {
		if _, err := os.Lstat(lock); err != nil {
			return
		}
		l, err := cli.TryLock(lock)
		if err == nil {
			l.Unlock()
			return
		}
		if !errors.Is(err, pf.ErrLocked) {
			return
		}
		if !signaled && !time.Now().Before(graceEnd) {
			signalOne(pid, start)
			signaled = true
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// identity is amdx's _ipc_identity: aid and short_id from the proxy's own `identity` command.
func identity(proxy, name, island string) (cli.Obj, error) {
	// _ipc_identity's timeout=30: a proxy that hangs here must not hold start.lock (and every hook's start) forever
	ctx, cancel := context.WithTimeout(context.Background(), identityTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, proxy, "identity", "--agent", name, "--island", island, "--state", stateDir(name))
	cmd.Env = proxyEnv("")
	hideConsoleWindow(cmd)
	cmd.WaitDelay = identityWaitDelay
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t := strings.TrimSpace(errb.String())
		if t == "" {
			t = strings.TrimSpace(out.String())
		}
		if len(t) > 300 {
			t = t[:300]
		}
		return nil, fmt.Errorf("ipc-proxy identity: %s", t)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	v, err := cli.LoadsOrdered([]byte(lines[len(lines)-1]))
	o, ok := v.(cli.Obj)
	if err != nil || !ok {
		return nil, errors.New(cli.IdentityReplyUnreadableText)
	}
	if !aidRE.MatchString(cli.GetStr(o, "aid")) || !shortIDRE.MatchString(cli.GetStr(o, "short_id")) {
		return nil, errors.New(cli.IdentityReplyBadText)
	}
	return o, nil
}

// stateDir is amdx's _ipc_state_dir.
func stateDir(name string) string {
	return filepath.Join(cli.StateHome(), "a4sx", "agents", name, "state")
}

// island is amdx's _ipc_island: config.json ipc.island, else CFG_DIR/mesh/default-island (created once).
func island(cfg cli.Obj) (string, error) {
	if isl := cli.GetStr(cfgSection(cfg, "ipc"), "island"); isl != "" {
		if !ipcNameRE.MatchString(isl) {
			return "", errors.New(cli.IslandBadText)
		}
		return isl, nil
	}
	path := filepath.Join(cli.CfgDir(), "mesh", "default-island")
	if raw, err := cli.ReadSmall(path); err == nil {
		if cur := strings.TrimSpace(raw); cur != "" {
			if !ipcNameRE.MatchString(cur) {
				return "", fmt.Errorf(cli.IslandFileBadText, cli.Tilde(path))
			}
			return cur, nil
		}
	}
	const alnum = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 6)
	rnd := randBytes(6)
	for i := range b {
		b[i] = alnum[int(rnd[i])%len(alnum)]
	}
	nw := "isl-" + string(b)
	// _a4sx_makedirs: only the missing folders are made (private); existing ones (~/.config) are left as they are
	if err := pf.MakedirsPrivate(filepath.Dir(path)); err != nil {
		return "", err
	}
	f, err := createExclusive(path)
	if errors.Is(err, os.ErrExist) {
		raw, err := cli.ReadSmall(path)
		return strings.TrimSpace(raw), err
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	_, err = f.WriteString(nw + "\n")
	return nw, err
}

// marker is amdx's _deploy_marker: folder (made private when missing) must be a private folder of ours; the marker
// in it holds aid (written when missing, refused when it names another agent).
func marker(folder, name, aid string) error {
	if err := pf.MakedirsPrivate(folder); err != nil {
		return err
	}
	fi, err := os.Lstat(folder)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf(cli.MarkerNotFolderText, folder)
	}
	if !cli.PrivateDirOK(folder) {
		return fmt.Errorf(cli.MarkerNotPrivateText, folder)
	}
	p := filepath.Join(folder, name)
	if fi, err := os.Lstat(p); err == nil {
		if !fi.Mode().IsRegular() {
			return fmt.Errorf(cli.MarkerNotPlainText, p)
		}
		raw, _ := cli.ReadSmall(p)
		got := strings.TrimSpace(raw)
		if got == aid {
			return nil
		}
		if got != "" {
			return fmt.Errorf(cli.MarkerOtherAgentText, p)
		}
	}
	return cli.WritePrivate(p, []byte(aid+"\n"))
}

// sockPathMax is the system's longest unix socket path (a test sets the other system's).
var sockPathMax = pf.SockPathMax

// proxyDirTooLong is amdx's _proxy_dir_too_long: by how many bytes the longest socket path below a proxy's folder d
// is over the system's limit, or 0. As the proxy measures it: every link resolved.
func proxyDirTooLong(d string) int {
	return max(0, len(filepath.Join(ipcproxy.Realpath(d), "run", "cc-socks", "4194304.sock"))-sockPathMax)
}

// longStateText: only Claude Code is known to take XDG_STATE_HOME where it is started, so only it gets that advice.
func longStateText(over int, harness string) string {
	home := ipcproxy.Realpath(cli.StateHome())
	text := cli.Format(cli.CellAttachTextLongState, "dir", cli.Clean(home, 400), "n", strconv.Itoa(len(home)),
		"max", strconv.Itoa(len(home)-over))
	if harness == cli.CellAttachHarness {
		text += " " + cli.CellAttachTextLongStateWay
	}
	return text
}

// tooLong is amdx's _cell_attach_too_long: the text when no attached cell's proxy could make its sockets below this
// state home, else "". Every cell's folder name has 16 characters, so this is known before there is a cell. On Windows
// no socket lies there (named pipes): the ipc-proxy's own one counts, with WinSockPathRefusal's text.
func tooLong(harness string) string {
	if cli.Win() {
		isl, _ := cli.Island() // an unusable one is said at the start
		if err := cli.WinSockPathRefusal(isl, sockPathMax); err != nil {
			return err.Error()
		}
		return ""
	}
	if n := proxyDirTooLong(ccattach.ProxyDirOf(ccattach.Root(), "")); n > 0 {
		return longStateText(n, harness)
	}
	return ""
}

// prepare is amdx's _deploy_proxy_prepare: the identity and the guard's two markers, holding its aid.
func prepare(d, name, proxy, harness string, cfg cli.Obj) error {
	if cli.Win() {
		if long := tooLong(harness); long != "" {
			return errors.New(long)
		}
	} else if n := proxyDirTooLong(d); n > 0 {
		return errors.New(longStateText(n, harness))
	}
	isl, err := island(cfg)
	if err != nil {
		return err
	}
	ident, err := identity(proxy, name, isl)
	if err != nil {
		return err
	}
	aid := cli.GetStr(ident, "aid")
	if !aidRE.MatchString(aid) {
		return errors.New(cli.IdentityUnreadableText)
	}
	if err := marker(filepath.Join(d, claudeDirName), overlayMarker, aid); err != nil {
		return err
	}
	return marker(filepath.Join(d, "run"), hrunMarker, aid)
}

// openKey is amdx's _mesh_open_key_fd: the stored key opened for the proxy without reading it: never through a
// link, ours, a regular private file.
func openKey(path string) (*os.File, error) {
	if _, err := os.Lstat(path); err != nil { // _mesh_launch_parts: `not os.path.exists(key)`
		return nil, errors.New(cli.NoMeshKeyText)
	}
	if t := keyLinkRefusal(path); t != "" {
		return nil, errors.New(t)
	}
	f, err := openKeyNoFollow(path)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !keyPrivate(f, path, fi) {
		f.Close()
		return nil, errors.New(keyPrivateRefusal(path))
	}
	return f, nil
}

// goOnlyRefusal is every refusal of this build that Python doesn't have, said before anything is stopped (T1b: a
// running proxy keeps running when the new one can't serve the cell).
func goOnlyRefusal(cfg cli.Obj) error {
	if cli.GetStr(cfgSection(cfg, "ipc"), "listen") != "" {
		return errors.New(cli.GoListenNotInBuildText)
	}
	return nil
}

// storedCredentials is amdx's _mesh_stored_credentials (allow_key: the cell's own key) as a yes/no: any a4sx
// sign-in or key stored for this user on this host besides the cell's own (by path only; nothing is read).
func storedCredentials(cfg cli.Obj, allowKey string) bool {
	_, old := cli.CfgDirs()
	for _, p := range []string{cli.SessionFile(), filepath.Join(old, "session"), filepath.Join(cli.CfgDir(), "apikey"),
		filepath.Join(old, "apikey")} {
		if _, err := os.Lstat(p); err == nil {
			return true
		}
	}
	if ref := cli.GetStr(cfgSection(cfg, "reasoning"), "key_ref"); strings.HasPrefix(ref, "file:") {
		if _, err := os.Lstat(expandUser(strings.TrimSpace(ref[5:]))); err == nil {
			return true
		}
	}
	root := filepath.Join(cli.StateA4sx(), "keys")
	if _, err := os.Lstat(filepath.Join(root, "mesh-join.key")); err == nil {
		return true
	}
	mine := pathID(allowKey)
	if ents, err := os.ReadDir(filepath.Join(root, "pinned")); err == nil {
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".key") && pathID(filepath.Join(root, "pinned", e.Name())) != mine {
				return true
			}
		}
	}
	if mids, err := os.ReadDir(cli.CellsRoot()); err == nil {
		for _, m := range mids {
			files, err := os.ReadDir(filepath.Join(cli.CellsRoot(), m.Name()))
			if err != nil {
				continue
			}
			for _, f := range files {
				p := filepath.Join(cli.CellsRoot(), m.Name(), f.Name())
				if strings.HasSuffix(f.Name(), ".key") && pathID(p) != mine {
					return true
				}
			}
		}
	}
	return false
}

func expandUser(p string) string {
	if p == "~" {
		return cli.Home()
	}
	if strings.HasPrefix(p, "~/") || (cli.Win() && strings.HasPrefix(p, `~\`)) {
		return filepath.Join(cli.Home(), p[2:])
	}
	return p
}

// pathID is amdx's _path_id: the real path, compared as this system compares paths.
func pathID(p string) string {
	if p == "" {
		return ""
	}
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		r, _ = filepath.Abs(p)
	}
	if cli.Win() {
		return strings.ToLower(filepath.Clean(r))
	}
	return r
}

// proxyEnv is the proxy's environment: this one without host/LLM/git/mesh credentials, scrubbed
// case-insensitively via agyattach.ScrubProxyEnv. For agy-attach ONLY, ANTIGRAVITY_LS_ADDRESS
// and ANTIGRAVITY_CSRF_TOKEN are forwarded so the agy proxy can snapshot them for
// `agentapi send-message` before scrubbing its own environment at startup (§41.J.1 Decision 6).
// The stored sign-in never goes into a child's environment or argv.
func proxyEnv(harness string) []string {
	raw := os.Environ()
	out := agyattach.ScrubProxyEnv(raw)
	out = cli.ScrubUITokenEnv(out)
	if harness == cli.AgyAttachHarness {
		for _, kv := range raw {
			name, _, _ := strings.Cut(kv, "=")
			switch strings.ToUpper(name) {
			case "ANTIGRAVITY_LS_ADDRESS", "ANTIGRAVITY_CSRF_TOKEN":
				out = append(out, kv)
			}
		}
	}
	return out
}

// appendOpenCodeServerEnv forwards OPENCODE_SERVER_PASSWORD (and OPENCODE_SERVER_USERNAME if set)
// from raw onto out, deduplicating case-insensitively. Strictly called ONLY for the opencode harness
// so OpenCode's loopback HTTP wake driver can snapshot them in memory before scrubbing its own env.
func appendOpenCodeServerEnv(out, raw []string) []string {
	var lastUser, lastPass string
	var hasUser, hasPass bool
	for _, kv := range raw {
		name, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch strings.ToUpper(name) {
		case "OPENCODE_SERVER_PASSWORD":
			lastPass, hasPass = kv, true
		case "OPENCODE_SERVER_USERNAME":
			lastUser, hasUser = kv, true
		}
	}
	if !hasPass && !hasUser {
		return out
	}
	filtered := make([]string, 0, len(out)+2)
	for _, kv := range out {
		name, _, _ := strings.Cut(kv, "=")
		up := strings.ToUpper(name)
		if (hasPass && up == "OPENCODE_SERVER_PASSWORD") || (hasUser && up == "OPENCODE_SERVER_USERNAME") {
			continue
		}
		filtered = append(filtered, kv)
	}
	if hasUser {
		filtered = append(filtered, lastUser)
	}
	if hasPass {
		filtered = append(filtered, lastPass)
	}
	return filtered
}

// proxyEnvForHarness returns the environment passed to the spawned ipc-proxy.
// For mcp-attach and agy-attach (or whenever an explicit envOverride is supplied), it scrubs
// host/LLM/git/mesh credentials via agyattach.ScrubProxyEnv (§41.K.4.2, §41.J.1).
func proxyEnvForHarness(h string, envOverride []string) []string {
	return proxyEnvForHarnessDisplay(h, "", envOverride)
}

// proxyEnvForHarnessDisplay returns the scrubbed environment passed to the spawned ipc-proxy.
// For agy-attach ONLY, ANTIGRAVITY_LS_ADDRESS and ANTIGRAVITY_CSRF_TOKEN are forwarded.
// For opencode ONLY (mcp-attach + display == "opencode"), OPENCODE_SERVER_PASSWORD (and
// OPENCODE_SERVER_USERNAME if set) are forwarded so the proxy can snapshot them in memory
// before scrubbing its own environment. ScrubProxyEnv itself remains globally untouched.
func proxyEnvForHarnessDisplay(h, harnessDisplay string, envOverride []string) []string {
	var out []string
	raw := envOverride
	if len(envOverride) > 0 {
		out = cli.ScrubUITokenEnv(agyattach.ScrubProxyEnv(envOverride))
	} else {
		raw = os.Environ()
		out = proxyEnv(h)
	}
	if h == cli.MCPAttachHarness && strings.TrimSpace(harnessDisplay) == cli.OpenCodeHarness {
		out = appendOpenCodeServerEnv(out, raw)
	}
	return out
}

func proxyArgvHarnessInDir(s cli.Streams, e cli.Cell, harness, attachDir string) ([]string, *os.File, error) {
	return proxyArgvHarnessInDirWithDisplay(s, e, harness, "", attachDir)
}

func proxyArgvHarnessInDirWithDisplay(s cli.Streams, e cli.Cell, harness, harnessDisplay, attachDir string) ([]string, *os.File, error) {
	h, disp, err := normalizeHarnessSpec(harness)
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(harnessDisplay) != "" {
		normDisp, ok := normalizeAllowedHarnessDisplay(harnessDisplay)
		if !ok {
			return nil, nil, os.ErrInvalid
		}
		disp = normDisp
	}
	cfg, err := loadConfig()
	if err != nil {
		cfg = nil
	}
	if e.MeshID == "" {
		return nil, nil, errors.New("no mesh")
	}
	if !isWinOrMac() && cli.GetStr(cfgSection(cfg, "mesh"), "proxy_user") != "" {
		return nil, nil, errors.New(cli.MeshTextCellUID)
	}
	proxy, err := proxyFileHarness(cfg, h)
	if err != nil {
		return nil, nil, err
	}
	caps := proxyCaps[proxy]
	d := attachDir
	if d == "" {
		d, err = ccattach.Dir()
		if err != nil {
			return nil, nil, err
		}
	}
	pd := ccattach.ProxyDirOf(d, e.InstanceID)
	if err := prepare(pd, e.Name, proxy, h, cfg); err != nil {
		return nil, nil, err
	}
	isl, err := island(cfg)
	if err != nil {
		return nil, nil, err
	}
	base := e.Base
	if !e.HasBase || base == "" {
		base, err = cli.RegBase()
		if err != nil {
			return nil, nil, err
		}
	}
	keep := storedCredentials(cfg, e.Key)
	if keep && !capTrue(caps, "keep_signins") {
		return nil, nil, fmt.Errorf(cli.KeepSigninsOldProxyText, cli.Prog)
	}
	key, err := openKey(e.Key)
	if err != nil {
		return nil, nil, err
	}
	argv := append(cli.ProxyRunArgv(proxy, e.Name, isl), "--config-dir", filepath.Join(pd, claudeDirName), "--runtime-dir", filepath.Join(pd, "run"),
		"--state", stateDir(e.Name), "--harness-kind", h, "--attach-dir", d)
	if disp != "" {
		argv = append(argv, "--harness", disp)
	}
	keyFlag := "--mesh-key-fd"
	if cli.Win() {
		keyFlag = "--mesh-key-handle"
	}
	argv = append(argv, "--mesh", e.MeshID, "--mesh-tier", "reduced", "--mesh-registry", cli.SchemeFor(base)+"://"+base,
		"--mesh-key-root", filepath.Join(cli.StateA4sx(), "keys"), keyFlag, inheritFD(0, key))
	if capTrue(caps, "client_info") {
		argv = append(argv, "--mesh-client-version", cli.Version)
	}
	if capTrue(caps, "launch_mode") {
		argv = append(argv, "--mesh-launch-mode", "permission_bypass=0,auto_allow_ipc=1")
	}
	argv = append(argv, "--mesh-cell", e.InstanceID)
	// a sign-in or key saved here never ends a cell's mesh mode: an older proxy needs this word for it
	if capTrue(caps, "keep_signins") {
		argv = append(argv, "--mesh-keep-signins")
	}
	if capTrue(caps, "relay_on_demand") {
		lst := cli.CellsListRW(cli.Streams{Out: io.Discard, Err: io.Discard}, false)
		if pins, ok := lst.RelayPins.Get(e.InstanceID); ok {
			for _, p := range listOf(pins) {
				if s, ok := p.(string); ok {
					argv = append(argv, "--mesh-relay-pin", s)
				}
			}
		}
	}
	if err := goOnlyRefusal(cfg); err != nil {
		key.Close()
		return nil, nil, err
	}
	// _mesh_launch_parts' notes for an attached cell (reduced isolation, no listener in this build)
	if cli.GetStr(cfgSection(cfg, "ipc"), "public") != "" {
		fmt.Fprintln(s.Err, fmt.Sprintf(cli.PublicIgnoredNoteText, cli.Prog, cli.Prog))
	}
	if v, _ := cfgSection(cfg, "mesh").Get("lan_share_cross_account"); v == true {
		fmt.Fprintln(s.Err, fmt.Sprintf(cli.LanShareIgnoredNoteText, cli.Prog, "reduced"))
	}
	return argv, key, nil
}

// startProxy is amdx's _cell_attach_start_proxy: start the attached cell's ipc-proxy, detached, when none of this
// build's is live: (pid, true), or (0, false) with why in `last` (and the proxy's log). A foreign live proxy (another
// build or version) is replaced only after this build's proxy has been probed: when it can't
// serve the cell, the running one keeps running. Never blocks for long.
func startProxy(s cli.Streams, e cli.Cell) (int, bool, bool) {
	return startProxyHarnessInDir(s, e, cli.CellAttachHarness, "")
}

func startProxyHarness(s cli.Streams, e cli.Cell, harness string) (int, bool, bool) {
	return startProxyHarnessInDir(s, e, harness, "")
}

// automatedBeforeLockHook is a nil-in-production test seam invoked right before
// automated proxy start acquires attach.lock/start.lock to test stopped-sentinel races.
var automatedBeforeLockHook func()

func startProxyHarnessInDir(s cli.Streams, e cli.Cell, harness, attachDir string) (int, bool, bool) {
	return startProxyHarnessInDirFull(s, e, harness, "", attachDir, nil, true)
}

func startProxyHarnessInDirWithOpts(s cli.Streams, e cli.Cell, harness, harnessDisplay, attachDir string, envOverride []string) (int, bool, bool) {
	return startProxyHarnessInDirFullWithUIToken(s, e, harness, harnessDisplay, attachDir, envOverride, true, "")
}

func startProxyHarnessInDirWithUIToken(s cli.Streams, e cli.Cell, harness, harnessDisplay, attachDir string, envOverride []string, uiTok string) (int, bool, bool) {
	return startProxyHarnessInDirFullWithUIToken(s, e, harness, harnessDisplay, attachDir, envOverride, true, uiTok)
}

func startProxyHarnessAutomatedInDirWithOpts(s cli.Streams, e cli.Cell, harness, harnessDisplay, attachDir string, envOverride []string) (int, bool, bool) {
	return startProxyHarnessInDirFullWithUIToken(s, e, harness, harnessDisplay, attachDir, envOverride, false, "")
}

func startProxyHarnessInDirFull(s cli.Streams, e cli.Cell, harness, harnessDisplay, attachDir string, envOverride []string, clearStopMark bool) (int, bool, bool) {
	return startProxyHarnessInDirFullWithUIToken(s, e, harness, harnessDisplay, attachDir, envOverride, clearStopMark, "")
}

func startProxyHarnessInDirFullWithUIToken(s cli.Streams, e cli.Cell, harness, harnessDisplay, attachDir string, envOverride []string, clearStopMark bool, uiTok string) (int, bool, bool) {
	last = lastStart{}
	h, disp, err := normalizeHarnessSpec(harness)
	if err != nil {
		last.Why = "bad harness"
		return 0, false, false
	}
	if strings.TrimSpace(harnessDisplay) != "" {
		normDisp, ok := normalizeAllowedHarnessDisplay(harnessDisplay)
		if !ok {
			last.Why = "bad harness"
			return 0, false, false
		}
		disp = normDisp
	}
	iid := e.InstanceID
	if !cli.MeshInsIDRE.MatchString(iid) {
		last.Why = "no cell"
		return 0, false, false
	}
	d := attachDir
	if d == "" {
		d, err = ccattach.Dir()
		if err != nil {
			last.Why = cli.ServerText(exitText(err), 300)
			return 0, false, false
		}
	}
	if clearStopMark {
		ccattach.StopMarkInDir(d, iid, false)
	} else if ccattach.StoppedInDir(d, iid) {
		return 0, false, false
	}
	live := ccattach.ProxyStateInDir(d, iid)
	if live != nil {
		// §41.J.1: never stop or replace a live proxy owned by another harness.
		if liveHarness(live, iid) != h {
			pid, _ := intOf(mustGet(live, "pid"))
			return pid, true, false
		}
		if foreign(live, iid) {
			cfg, _ := loadConfig()
			_, err := proxyFileHarness(cfg, h)
			if err == nil {
				err = goOnlyRefusal(cfg) // #3349 S2: every refusal before the stop, never after it
			}
			if err != nil {
				fmt.Fprintln(s.Err, cli.Prog+": "+fmt.Sprintf(cli.GoKeepsRunningText, strings.TrimPrefix(exitText(err), cli.Prog+": ")))
				pid, _ := intOf(mustGet(live, "pid"))
				return pid, true, false
			}
			stopForeignInDir(d, live, iid)
			if stillRuns(d, live, iid) {
				return failStillRuns(d, live, e)
			}
			live = ccattach.ProxyStateInDir(d, iid)
		}
	}
	if live != nil {
		pid, _ := intOf(mustGet(live, "pid"))
		return pid, true, false
	}
	pd := ccattach.ProxyDirOf(d, iid)
	baseDir := cli.StateHome()
	if attachDir != "" {
		baseDir = filepath.Dir(filepath.Clean(d))
	}
	if err := cli.EnsurePrivateDir(pd, baseDir); err != nil {
		last.Why = cli.ServerText(exitText(err), 300)
		return 0, false, false
	}
	if !clearStopMark && automatedBeforeLockHook != nil {
		automatedBeforeLockHook()
	}
	log := filepath.Join(pd, proxyLogName)
	last.Log = log
	lk, err := cli.TryLock(filepath.Join(pd, startLockName))
	if errors.Is(err, pf.ErrLocked) {
		return 0, false, true // another start of this cell is under way: that start is this one
	}
	if err != nil {
		return fail(log, err)
	}
	defer lk.Unlock()
	if !clearStopMark && ccattach.StoppedInDir(d, iid) {
		return 0, false, false
	}
	argv, key, err := proxyArgvHarnessInDirWithDisplay(s, e, harness, harnessDisplay, d)
	if err != nil {
		return fail(log, err)
	}
	var attachLk *cli.FileLock
	if !clearStopMark {
		var lerr error
		attachLk, lerr = ccattach.Lock(d, 2*time.Second)
		if lerr != nil {
			key.Close()
			return fail(log, lerr)
		}
		if ccattach.StoppedInDir(d, iid) {
			attachLk.Unlock()
			key.Close()
			return 0, false, false
		}
	}
	if lf, err := openLogAppend(log); err == nil {
		fmt.Fprintf(lf, "%s %s\n", time.Now().UTC().Format("2006-01-02T15:04:05Z"), startMark)
		lf.Close()
	}
	spawnFiles := []*os.File{key}
	spawnEnv := proxyEnvForHarnessDisplay(h, disp, envOverride)
	var uiTokFile *os.File
	uiTokApplied := false
	if h == cli.MCPAttachHarness {
		tok := uiTok
		if tok == "" {
			tok = cli.ReadUITokenFromPipeEnv()
		} else {
			_ = os.Unsetenv(cli.EnvUITokenHandle)
			_ = os.Unsetenv(cli.EnvUITokenFD)
			_ = os.Unsetenv(cli.EnvUITokenLegacy)
		}
		if tok != "" {
			if tf, terr := makeUITokenPipeFn(tok); terr == nil {
				uiTokFile = tf
				spawnFiles = append(spawnFiles, tf)
				spawnEnv = append(spawnEnv, cli.UITokenEnvName()+"="+inheritFD(len(spawnFiles)-1, tf))
				uiTokApplied = true
			} else if lf, lerr := openLogAppend(log); lerr == nil {
				fmt.Fprintf(lf, "%s ui token pipe failed: %s\n", time.Now().UTC().Format("2006-01-02T15:04:05Z"), cli.Clean(terr.Error(), 200))
				lf.Close()
			}
		}
	}
	pid, err := spawnDetached(argv, nil, log, spawnFiles, spawnEnv)
	if attachLk != nil {
		attachLk.Unlock()
	}
	if uiTokFile != nil {
		uiTokFile.Close() // the token pipe stays with the child only
	}
	key.Close() // the key stays with the child only
	if err != nil {
		return fail(log, err)
	}
	if code, ended := waitStartInDir(d, iid, pid); ended {
		lastLine := logTail(log)
		why := cli.ServerText(lastLine, 300)
		if why == "" {
			why = "exit code " + code
		}
		last.Why = why
		return 0, false, false
	}
	if uiTokApplied {
		last.UITokenApplied = true
	}
	return pid, true, false
}

func exitText(err error) string {
	var x *cli.ExitError
	if errors.As(err, &x) {
		return x.Text
	}
	return err.Error()
}

// makeUITokenPipeFn creates the inherited UI approval token pipe (swapped in tests).
var makeUITokenPipeFn = cli.MakeUITokenPipe

func fail(log string, err error) (int, bool, bool) {
	why := cli.ServerText(strings.TrimPrefix(exitText(err), cli.Prog+": "), 300)
	if why == "" {
		why = "error"
	}
	last.Why = why
	if lf, e := openLogAppend(log); e == nil {
		fmt.Fprintf(lf, cli.ProxyDidntStartLogText, time.Now().UTC().Format("2006-01-02T15:04:05Z"), cli.Prog, why)
		lf.Close()
	}
	return 0, false, false
}

func waitStartInDir(d, iid string, pid int) (string, bool) {
	end := time.Now().Add(startWait)
	sp := spawnedOf(pid)
	for {
		if d != "" && ccattach.ProxyStateInDir(d, iid) != nil {
			forgetSpawn(pid)
			return "", false
		}
		if sp != nil {
			if code, done := sp.poll(); done {
				forgetSpawn(pid)
				if code != alreadyExit {
					return itoa(code), true
				}
				sp = nil
			}
		}
		if time.Now().After(end) {
			return "", false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// logTail is the proxy log's last line that isn't a start mark (from its last 4 KiB).
func logTail(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return ""
	}
	off := fi.Size() - 4096
	if off < 0 {
		off = 0
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return ""
	}
	b, _ := io.ReadAll(f)
	lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := lines[i]
		if strings.TrimSpace(l) != "" && !strings.HasSuffix(strings.TrimRight(l, " "), " "+startMark) {
			return l
		}
	}
	return ""
}
