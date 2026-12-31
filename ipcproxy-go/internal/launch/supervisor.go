package launch

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/localapi"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/meshcmd"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	ProxyStderrLogFile  = "proxy.stderr.log"
	LaunchNoticesLog    = "launch-notices.log"
	DefaultGraceTimeout = 10 * time.Second
)

type Deps struct {
	ClaudeBin, ProxyBin, ExePath, Cwd string
	GOOS                              string
	GraceTimeout, IdentityTimeout     time.Duration
	Now                               func() time.Time
	Env                               []string
	Stdin                             io.Reader
	MessagingPipe                     MessagingPipeProvider
	ProxyProbe                        func(path string) (cli.Obj, error)
	StopCh                            <-chan struct{}
	SkipProxy                         bool
	noted                             *bool // set when the app can say why a4sx didn't make this start by itself
	// Terminal: are stdin and stdout a terminal? nil: no.
	Terminal func() bool
	// CellByCode takes a cell code (`--cell <code>`, or "-": from stdin); store redeems it and stores its cell's key
	// (wantMesh: a mesh id or ""), and tells stored about it. nil: this build of the command can't, and a code is refused before it is read.
	CellByCode func(s cli.Streams, given string) (store func(wantMesh string, stored func(*cli.Cell)) (*cli.Cell, error), err error)
}
type LaunchNotices struct {
	mu             sync.Mutex
	path           string
	secrets, lines []string
}

func (n *LaunchNotices) Add(msg string) {
	if n == nil || strings.TrimSpace(msg) == "" {
		return
	}
	clean := strings.NewReplacer("\r", " ", "\n", " ").Replace(msg)
	for _, sec := range n.secrets {
		clean = strings.ReplaceAll(clean, sec, "<redacted>")
	}
	clean = errSecretish.ReplaceAllString(clean, "<redacted>")
	n.mu.Lock()
	n.lines = append(n.lines, clean)
	n.mu.Unlock()
	if f, err := openPrivateLogAppend(n.path); err == nil {
		_, _ = f.WriteString(time.Now().UTC().Format(time.RFC3339) + " " + clean + "\n")
		_ = f.Close()
	}
}

type SuperviseConfig struct {
	HarnessArgv, HarnessEnv, ProxyArgv, ProxyEnv, Secrets []string
	ProxyLogPath, NoticesLogPath, KeyFilePath             string
	RequireProxy                                          bool
	Stdin                                                 io.Reader
	Streams                                               cli.Streams
	GraceTimeout                                          time.Duration
	OnHarnessStart, OnProxyStart                          func(pid int)
	BeforeHarness                                         func()
	StopAsked                                             func() (status int, asked bool) // once Claude Code runs: was a4sx stopped meanwhile?
	OnProxyExit                                           func(code int)                  // the proxy stopped while Claude Code runs
	OnEnding                                              func()                          // Claude Code has ended, the proxy is still finishing
	OnTick                                                func()
	StopCh                                                <-chan struct{}
}

// startHarness starts Claude Code, but not for a person who has stopped a4sx meanwhile: kill ends it then. ran comes right
// after the start, before a stop is looked at.
func startHarness(cfg SuperviseConfig, harness *exec.Cmd, ran, kill func()) error {
	if cfg.BeforeHarness != nil {
		cfg.BeforeHarness()
	}
	if err := harness.Start(); err != nil {
		return fmt.Errorf(TextFailedStartHarness, err)
	}
	ran()
	if cfg.StopAsked != nil {
		if status, asked := cfg.StopAsked(); asked {
			kill()
			_ = harness.Wait()
			return cli.ExitStatus(status)
		}
	}
	return nil
}

func Supervise(cfg SuperviseConfig) (int, error) {
	if len(cfg.HarnessArgv) == 0 {
		return 1, errors.New(TextEmptyHarnessArgv)
	}
	if cfg.GraceTimeout <= 0 {
		cfg.GraceTimeout = DefaultGraceTimeout
	}
	notices := &LaunchNotices{path: cfg.NoticesLogPath, secrets: slices.DeleteFunc(slices.Clone(cfg.Secrets), func(s string) bool { return len(s) < 8 })}
	rc, err := supervisePlatform(cfg, notices)
	if cfg.Streams.Err != nil {
		notices.mu.Lock()
		for _, ln := range notices.lines {
			if strings.HasPrefix(ln, cli.Prog+": ") {
				fmt.Fprintln(cfg.Streams.Err, ln)
			} else {
				fmt.Fprintf(cfg.Streams.Err, "%s: %s\n", cli.Prog, ln)
			}
		}
		notices.mu.Unlock()
	}
	return rc, err
}
func superviseLoop(harness, proxy *exec.Cmd, proxyCh chan error, sigCh <-chan os.Signal, onSig func(os.Signal), onStop, stopProxy func(), cfg SuperviseConfig, notices *LaunchNotices) (error, bool) {
	harnessCh := make(chan error, 1)
	go func() { harnessCh <- harness.Wait() }()
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	var harnessErr error
	proxyDone, proxyWarned, stopAsked := proxy == nil, false, false
waitLoop:
	for {
		select {
		case harnessErr = <-harnessCh:
			break waitLoop
		case perr := <-proxyCh:
			if proxyDone = true; !proxyWarned {
				proxyWarned = true
				notices.Add(fmt.Sprintf(TextProxyStoppedFmt, exitCodeOf(perr)))
				if cfg.OnProxyExit != nil {
					cfg.OnProxyExit(exitCodeOf(perr))
				}
			}
		case sig := <-sigCh:
			if onSig != nil {
				onSig(sig)
			}
		case <-cfg.StopCh:
			if stopAsked = true; onStop != nil {
				onStop()
			}
		case <-ticker.C:
			if cfg.OnTick != nil {
				cfg.OnTick()
			}
		}
	}
	if proxy != nil && !proxyDone {
		if cfg.OnEnding != nil {
			cfg.OnEnding()
		}
		stopProxy()
		timer := time.NewTimer(cfg.GraceTimeout)
		select {
		case <-proxyCh:
			timer.Stop()
		case <-timer.C:
			_ = proxy.Process.Kill()
			<-proxyCh
		}
	}
	return harnessErr, stopAsked
}
func BuildProxyArgv(proxyBin string, cell *cli.Cell, opts *Options, island string, ov OverlayResult, stateDir, spath, senderDir, tier string) []string {
	argv := append(cli.ProxyRunArgv(proxyBin, cell.Name, island), "--config-dir", ov.Overlay, "--runtime-dir", ov.Hrun, "--state", stateDir)
	if cell.MeshID == "" {
		return argv
	}
	regURL, err := ResolveMeshRegistryURL(cell)
	if err != nil {
		base := CellKeyBase(cell.Key)
		regURL = cli.SchemeFor(base) + "://" + base
	}
	argv = append(argv, "--mesh", cell.MeshID, "--mesh-tier", tier, "--mesh-registry", regURL, "--mesh-key-root", filepath.Join(cli.StateA4sx(), "keys"),
		"--mesh-settings", spath, "--mesh-cell", cell.InstanceID, "--sender-notices-dir", senderDir)
	if tier == "reduced" { // a sign-in or key saved here never ends a cell's mesh mode; every launcher says it the same way
		argv = append(argv, "--mesh-keep-signins")
	}
	if opts.MeshPresenceNotices {
		argv = append(argv, "--mesh-presence-notices")
	}
	for _, iface := range opts.MeshLanInterfaces {
		argv = append(argv, "--mesh-lan-interface", iface)
	}
	return argv
}

var protectedChildEnv = map[string]bool{
	"CLAUDE_CONFIG_DIR": true, "XDG_RUNTIME_DIR": true, "A4SX_HARNESS": true, MeshSessionEnv: true,
	ClaudeSecureStorageEnv: true, "ANTHROPIC_BASE_URL": true, "ANTHROPIC_AUTH_TOKEN": true,
	"ANTHROPIC_API_KEY": true, "ANTHROPIC_CUSTOM_HEADERS": true, "EMIT_TOKEN_FILE": true,
}

func isParentSessionEnv(k string, isWin bool) bool {
	if isWin {
		return strings.EqualFold(k, "A4SX_SESSION_ID") || strings.EqualFold(k, "A4SX_CELL")
	}
	return k == "A4SX_SESSION_ID" || k == "A4SX_CELL"
}

func BuildChildEnv(baseEnv []string, overlay, hrun string, port int, secret, upstreamKey string, isMesh bool, extraEnv []string) []string {
	return buildChildEnvForOS(baseEnv, overlay, hrun, port, secret, upstreamKey, isMesh, extraEnv, cli.Win())
}

func buildChildEnvForOS(baseEnv []string, overlay, hrun string, port int, secret, upstreamKey string, isMesh bool, extraEnv []string, isWin bool) []string {
	base := make(map[string]string, len(baseEnv))
	for _, kv := range baseEnv {
		if k, v, ok := strings.Cut(kv, "="); ok {
			base[k] = v
		}
	}
	child, _ := BuildLocalLoginEnv(base)
	if port > 0 {
		child = localapi.ChildEnv(base, port, secret, upstreamKey)
	}
	for _, kv := range extraEnv {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			up := strings.ToUpper(k)
			if protectedChildEnv[up] || isParentSessionEnv(k, isWin) || slices.ContainsFunc(legacyStripPfx, func(p string) bool { return strings.HasPrefix(up, p) }) {
				continue
			}
			child[k] = v
		}
	}
	setChild := func(k, v string) {
		for existing := range child {
			if strings.EqualFold(existing, k) && existing != k {
				delete(child, existing)
			}
		}
		child[k] = v
	}
	setChild("CLAUDE_CONFIG_DIR", overlay)
	setChild("XDG_RUNTIME_DIR", hrun)
	setChild("A4SX_HARNESS", "1")
	for existing := range child { // launched from an attached session: that cell's, not this one's
		if isParentSessionEnv(existing, isWin) {
			delete(child, existing)
		}
	}
	if isMesh {
		setChild(MeshSessionEnv, "1")
	}
	if isWin {
		hasNoCurDir := false
		for existing := range child {
			if strings.EqualFold(existing, winNoCurrentDirEnv) {
				hasNoCurDir = true
				break
			}
		}
		if !hasNoCurDir {
			child[winNoCurrentDirEnv] = "1"
		}
	}
	out := make([]string, 0, len(child))
	for k, v := range child {
		out = append(out, k+"="+v)
	}
	slices.Sort(out)
	return out
}
const winNoCurrentDirEnv = "NoDefaultCurrentDirectoryInExePath"

func ensureWinDefaultEnv(env []string, isWin bool) []string {
	if !isWin {
		return env
	}
	for _, kv := range env {
		if k, _, ok := strings.Cut(kv, "="); ok && strings.EqualFold(k, winNoCurrentDirEnv) {
			return env
		}
	}
	return append(append([]string(nil), env...), winNoCurrentDirEnv+"=1")
}

func BuildProxyEnv(baseEnv []string, secrets ...string) (out []string) {
	for _, kv := range baseEnv {
		k, v, ok := strings.Cut(kv, "=")
		if ok && !localScrubKey[strings.ToUpper(k)] && !slices.ContainsFunc(secrets, func(s string) bool { return s != "" && strings.Contains(v, s) }) {
			out = append(out, kv)
		}
	}
	return out
}

const (
	meshProtoVersion       = "a4sx-mesh/0.1"
	proxyProbeTimeout      = 15 * time.Second
	proxyProbeWaitDelay    = 2 * time.Second
	proxyIdentityWaitDelay = 250 * time.Millisecond
	proxyProbeMaxOutByte   = 64 << 10
	defaultIslandMaxByte   = 256
	cmdShimUnsafeChars     = "&|<>^%!\"\r\n"
)

var (
	proxyIdentityTimeout = 15 * time.Second
	proxyAidRE           = regexp.MustCompile(`^I[A-Za-z0-9_-]{43}$`)
	proxyShortIDRE       = regexp.MustCompile(`^[A-Za-z0-9_-]{8}$`)
	ipcIslandRE          = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,47}$`)
)

// ResolveMeshRegistryURL validates a stored cell's registry base and returns its scheme-qualified
// origin (http:// ONLY for loopback 127.0.0.1 / [::1] / localhost; https:// for everything else).
// Fails closed on whitespace, control chars, userinfo, paths, queries, fragments, or invalid hosts.
func ResolveMeshRegistryURL(cell *cli.Cell) (string, error) {
	raw := ""
	if cell != nil && cell.Key != "" {
		if meta := cli.KeyMeta(cell.Key); meta != nil {
			if v, ok := meta.Get("base"); ok && v != nil {
				s, isStr := v.(string)
				if !isStr {
					return "", cli.Exit(cli.Prog + ": " + cli.BaseRefusal("bad_host", "", ""))
				}
				raw = s
			}
		}
	}
	if raw == "" && cell != nil && cell.HasBase && cell.Base != "" {
		raw = cell.Base
	}
	if raw == "" {
		base := CellKeyBase("")
		return cli.SchemeFor(base) + "://" + base, nil
	}
	return validateMeshRegistryBase(raw)
}

func validateMeshRegistryBase(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", cli.Exit(cli.Prog + ": " + cli.BaseRefusal("bad_host", "", ""))
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' {
			return "", cli.Exit(cli.Prog + ": " + cli.BaseRefusal("bad_host", "", ""))
		}
	}
	if strings.ContainsAny(raw, `@\?#`) {
		why := "bad_host"
		if strings.Contains(raw, "@") {
			why = "userinfo"
		}
		return "", cli.Exit(cli.Prog + ": " + cli.BaseRefusal(why, "", ""))
	}
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		sch := strings.ToLower(rest[:i])
		if sch != "http" && sch != "https" {
			return "", cli.Exit(cli.Prog + ": " + cli.BaseRefusal("bad_host", "", ""))
		}
		rest = rest[i+3:]
	}
	rest = strings.TrimSuffix(rest, "/")
	if rest == "" || strings.Contains(rest, "/") {
		return "", cli.Exit(cli.Prog + ": " + cli.BaseRefusal("bad_host", "", ""))
	}
	host, prob := cli.BaseHost(raw)
	if prob != "" || host == "" {
		return "", cli.Exit(cli.Prog + ": " + cli.BaseRefusal(prob, "", ""))
	}
	scheme := cli.SchemeFor(strings.ToLower(host))
	return scheme + "://" + host, nil
}

// resolvePlatformIsolation computes (sandbox, warning, err) for the target GOOS.
// On macOS (darwin): never silently drop sandbox — non-mesh cells require --no-sandbox,
// mesh cells refuse --no-sandbox / --mesh-isolated and require --mesh-reduced-isolation,
// warning with the mesh name on every start.
// Windows and Linux keep their existing behavior unchanged (still refusing --cell + --no-sandbox for mesh cells).
func resolvePlatformIsolation(goos string, opts *Options, cell *cli.Cell) (sandbox bool, warning string, err error) {
	isMesh := cell != nil && cell.MeshID != ""
	if isMesh && opts.NoSandbox && !opts.MeshReducedIsolation {
		return false, "", cli.Exit(fmt.Sprintf(TextRefuseNoSandboxCell, cli.Prog))
	}
	byCode := cell != nil && cell.Name == "" // `--cell -`, before its code is read: the cell has no name yet
	switch goos {
	case "darwin":
		if !isMesh {
			if !opts.NoSandbox {
				return false, "", cli.Exit(cli.Prog + ": " + TextMacNoSandbox)
			}
			return false, "", nil
		}
		if byCode && opts.MeshIsolated {
			return false, "", exitFmt(TextCodeIsolatedRefused)
		}
		if opts.MeshIsolated {
			why := fmt.Sprintf(TextCellReducedWhyMac, cli.Prog)
			why = strings.TrimPrefix(why, "Why: ")
			if idx := strings.Index(why, ". "); idx >= 0 {
				why = why[:idx]
			}
			why = strings.TrimSuffix(why, ".")
			return false, "", cli.Exit(cli.Prog + ": " + cli.Format(TextMacCellIsolatedRefused, "cell", cell.Name, "why", why))
		}
		if !byCode && !opts.MeshReducedIsolation {
			return false, "", cli.Exit(cli.Prog + ": " + cli.Format(TextMacCellReducedRequired, "cell", cell.Name))
		}
		mname := cell.MeshName
		if mname == "" {
			mname = cell.MeshID
		}
		return false, cli.Format(TextCellReducedWarning, "a", mname), nil
	case "windows":
		return false, "", nil
	default:
		return !opts.NoSandbox && !opts.MeshReducedIsolation, "", nil
	}
}

// CheckStartAccepted checks whether `a4sx launch` will accept args for (cellName, meshID)
// on goos without touching disk, acquiring the launch lock, or starting any process.
// Used by the desktop app to verify a start will be accepted BEFORE stopping a running cell.
func CheckStartAccepted(goos string, args []string, cellName, meshID string) error {
	if goos == "" {
		goos = runtime.GOOS
	}
	opts, err := ParseFlagsForOS(args, goos)
	if err != nil {
		return err
	}
	if !opts.HasCell {
		return exitFmt(TextNeedCellFlag)
	}
	name := strings.TrimSpace(cellName)
	if name == "" {
		name = strings.TrimSpace(opts.Cell)
	}
	mesh := strings.TrimSpace(meshID)
	if mesh == "" {
		mesh = strings.TrimSpace(opts.Mesh)
	}
	if strings.EqualFold(mesh, StandaloneMeshDir) {
		mesh = ""
	}
	cell := &cli.Cell{StoredCell: cli.StoredCell{Name: name, MeshID: mesh}}
	_, _, err = resolvePlatformIsolation(goos, opts, cell)
	return err
}

type identityCappedWriter struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	max       int
	truncated bool
	onCap     func()
}

func (w *identityCappedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	rem := w.max - w.buf.Len()
	triggerCancel := false
	if rem > 0 {
		if len(p) <= rem {
			_, _ = w.buf.Write(p)
		} else {
			_, _ = w.buf.Write(p[:rem])
			if !w.truncated {
				w.truncated = true
				triggerCancel = true
			}
		}
	} else if len(p) > 0 {
		if !w.truncated {
			w.truncated = true
			triggerCancel = true
		}
	}
	cb := w.onCap
	w.mu.Unlock()
	if triggerCancel && cb != nil {
		cb()
	}
	return len(p), nil
}

func (w *identityCappedWriter) snapshot() (string, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String(), w.truncated
}

// proxyIdentity runs `a4sx-ipc-proxy identity --agent <name> --island <island> --state <stateDir>`
// to create or read the agent's real identity (aid + short_id), matching attachcmd.identity and Python _ipc_identity.
func proxyIdentity(proxyBin, name, island, stateDir string, baseEnv []string) (string, string, error) {
	return proxyIdentityWithTimeout(proxyBin, name, island, stateDir, baseEnv, proxyIdentityTimeout)
}

func proxyIdentityWithTimeout(proxyBin, name, island, stateDir string, baseEnv []string, timeout time.Duration) (string, string, error) {
	if timeout <= 0 {
		timeout = proxyIdentityTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, proxyBin, "identity", "--agent", name, "--island", island, "--state", stateDir)
	cmd.Env = BuildProxyEnv(baseEnv)
	cmd.Stdin = nil
	out := &identityCappedWriter{max: proxyProbeMaxOutByte, onCap: cancel}
	errb := &identityCappedWriter{max: proxyProbeMaxOutByte}
	cmd.Stdout, cmd.Stderr = out, errb
	// Bound pipe drain after child exit so a spawned grandchild inheriting stdout/stderr
	// cannot hang cmd.Wait() past timeout/WaitDelay.
	cmd.WaitDelay = proxyIdentityWaitDelay
	waitErr := cmd.Run()
	outStr, outTrunc := out.snapshot()
	errStr, _ := errb.snapshot()
	if outTrunc {
		return "", "", errors.New(cli.IdentityReplyUnreadableText)
	}
	if waitErr != nil {
		t := strings.TrimSpace(errStr)
		if t == "" {
			t = strings.TrimSpace(outStr)
		}
		if t == "" {
			t = waitErr.Error()
		}
		return "", "", fmt.Errorf("ipc-proxy identity: %s", cli.ServerText(t, 300))
	}
	lines := strings.Split(strings.TrimSpace(outStr), "\n")
	v, err := cli.LoadsOrdered([]byte(strings.TrimSpace(lines[len(lines)-1])))
	obj, ok := v.(cli.Obj)
	if err != nil || !ok {
		return "", "", errors.New(cli.IdentityReplyUnreadableText)
	}
	aid, shortID := cli.GetStr(obj, "aid"), cli.GetStr(obj, "short_id")
	if !proxyAidRE.MatchString(aid) || !proxyShortIDRE.MatchString(shortID) {
		return "", "", errors.New(cli.IdentityReplyBadText)
	}
	return aid, shortID, nil
}

// loadLaunchConfigObj reads explicit --config / A4SX_CONFIG or the user's own config.json as an ordered JSON object.
// Follows symlinks safely on read (matching Python _load_config): uses Lstat only to detect a truly absent
// own config.json (dangling symlinks stop with an error), opens non-blocking and validates f.Stat().IsRegular()
// on the opened descriptor so FIFOs/devices/dirs fail closed without hanging.
func loadLaunchConfigObj(configPath string, baseEnv []string) (cli.Obj, error) {
	p := strings.TrimSpace(configPath)
	explicit := p != ""
	if !explicit {
		if envCfg := strings.TrimSpace(envLookup(baseEnv, cli.EnvPrefix+"CONFIG")); envCfg != "" {
			p = expandHomePath(envCfg)
			explicit = true
		}
	} else {
		p = expandHomePath(p)
	}
	if p == "" {
		p = cli.ConfigPath()
	}
	_, lerr := os.Lstat(p)
	if errors.Is(lerr, os.ErrNotExist) {
		if explicit {
			return nil, cli.Exit(fmt.Sprintf("%s: %s not found", cli.Prog, cli.Clean(cli.Tilde(p), 200)))
		}
		return nil, nil
	}
	if lerr != nil {
		return nil, cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, cli.Clean(lerr.Error(), 200)))
	}
	f, err := openConfigReadOnly(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, cli.Exit(fmt.Sprintf("%s: %s not found", cli.Prog, cli.Clean(cli.Tilde(p), 200)))
		}
		return nil, cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, cli.Clean(err.Error(), 200)))
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, cli.Clean(err.Error(), 200)))
	}
	if !fi.Mode().IsRegular() {
		return nil, cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, fmt.Sprintf(cli.ConfigNotJSONText, cli.Clean(cli.Tilde(p), 200))))
	}
	const maxConfigBytes = 16 << 20
	if fi.Size() > maxConfigBytes {
		return nil, cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, fmt.Sprintf(cli.ConfigNotJSONText, cli.Clean(cli.Tilde(p), 200))))
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, cli.Clean(err.Error(), 200)))
	}
	if len(data) > maxConfigBytes {
		return nil, cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, fmt.Sprintf(cli.ConfigNotJSONText, cli.Clean(cli.Tilde(p), 200))))
	}
	raw := string(data)
	v, err := cli.LoadsOrdered([]byte(strings.TrimPrefix(raw, "\ufeff")))
	if err != nil {
		return nil, cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, fmt.Sprintf(cli.ConfigNotJSONText, cli.Clean(cli.Tilde(p), 200))))
	}
	obj, ok := v.(cli.Obj)
	if !ok {
		return nil, cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, fmt.Sprintf(cli.ConfigNotJSONText, cli.Clean(cli.Tilde(p), 200))))
	}
	return obj, nil
}

func objToMap(v any) any {
	switch x := v.(type) {
	case cli.Obj:
		m := make(map[string]any, len(x))
		for _, kv := range x {
			m[kv.K] = objToMap(kv.V)
		}
		return m
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = objToMap(e)
		}
		return out
	default:
		return v
	}
}

func loadLaunchConfig(configPath string, baseEnv []string) (map[string]any, error) {
	obj, err := loadLaunchConfigObj(configPath, baseEnv)
	if err != nil || obj == nil {
		return nil, err
	}
	if iv, ok := cli.Get(obj, "ipc"); ok && iv != nil {
		if ipcObj, ok := iv.(cli.Obj); ok {
			if wv, hasW := cli.Get(ipcObj, IpcWritesKey); hasW {
				if _, isBool := wv.(bool); !isBool {
					return nil, cli.Exit(fmt.Sprintf("%s: "+cli.IpcWritesBoolBadText, cli.Prog, IpcWritesKey))
				}
			}
		}
	}
	m, _ := objToMap(obj).(map[string]any)
	return m, nil
}

// resolveConfigIsland reads ipc.island from explicit --config / A4SX_CONFIG or the user's own config.json.
// An explicit valid --config without ipc.island returns "", nil and does NOT fall through to user's config.json.
func resolveConfigIsland(configPath string, baseEnv []string) (string, error) {
	v, err := loadLaunchConfigObj(configPath, baseEnv)
	if err != nil || v == nil {
		return "", err
	}
	iv, hasIpc := cli.Get(v, "ipc")
	if !hasIpc || iv == nil {
		return "", nil
	}
	if _, ok := iv.(cli.Obj); !ok {
		return "", cli.Exit(cli.Prog + ": " + cli.IslandBadText)
	}
	islVal, hasIsl := cli.Get(iv, "island")
	if !hasIsl || islVal == nil {
		return "", nil
	}
	isl, ok := islVal.(string)
	if !ok {
		return "", cli.Exit(cli.Prog + ": " + cli.IslandBadText)
	}
	if isl == "" {
		return "", nil
	}
	if !ipcIslandRE.MatchString(isl) {
		return "", cli.Exit(cli.Prog + ": " + cli.IslandBadText)
	}
	return isl, nil
}

func validateIslandParentDirs(meshDir string) error {
	if err := checkAncestorDirLinks(meshDir); err != nil {
		return err
	}
	return validateMeshDirTarget(meshDir)
}

func readValidatedDefaultIsland(path string) (string, bool, error) {
	if err := validateIslandParentDirs(filepath.Dir(path)); err != nil {
		return "", false, err
	}
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", true, cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, cli.Clean(err.Error(), 200)))
	}
	if fi.Mode()&os.ModeSymlink != 0 || pf.IsReparsePoint(path) || !fi.Mode().IsRegular() || fi.Size() > defaultIslandMaxByte {
		return "", true, cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.IslandFileBadText, cli.Tilde(path)))
	}
	f, err := pf.OpenNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return "", true, cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, cli.Clean(err.Error(), 200)))
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > defaultIslandMaxByte {
		return "", true, cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.IslandFileBadText, cli.Tilde(path)))
	}
	if err := checkAndTightenDefaultIslandFile(f, st, path); err != nil {
		return "", true, err
	}
	data, err := io.ReadAll(io.LimitReader(f, defaultIslandMaxByte+1))
	if err != nil || len(data) > defaultIslandMaxByte {
		return "", true, cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.IslandFileBadText, cli.Tilde(path)))
	}
	s := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if !ipcIslandRE.MatchString(s) {
		return "", true, cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.IslandFileBadText, cli.Tilde(path)))
	}
	return s, true, nil
}

// ResolveDefaultIsland returns the island for launch: explicit config ipc.island, else
// <CfgDir>/mesh/default-island (created once atomically as isl- + 6 random chars, matching
// attachcmd.island and Python _ipc_island so launched and attached cells share the exact same island).
func ResolveDefaultIsland(configPath string) (string, error) {
	return resolveIslandForLaunch(configPath, os.Environ(), true)
}

func resolveIslandForLaunch(configPath string, baseEnv []string, create bool) (string, error) {
	isl, err := resolveConfigIsland(configPath, baseEnv)
	if err != nil {
		return "", err
	}
	if isl != "" {
		return isl, nil
	}
	path := filepath.Join(cli.CfgDir(), "mesh", "default-island")
	cur, exists, err := readValidatedDefaultIsland(path)
	if err != nil {
		return "", err
	}
	if exists {
		return cur, nil
	}
	if !create {
		return "default", nil
	}
	const alnum = "abcdefghijklmnopqrstuvwxyz0123456789"
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	var b [6]byte
	for i := range b {
		b[i] = alnum[int(rnd[i])%len(alnum)]
	}
	nw := "isl-" + string(b[:])
	meshDir := filepath.Dir(path)
	if err := pf.MakedirsPrivate(meshDir); err != nil {
		return "", err
	}
	if err := validateIslandParentDirs(meshDir); err != nil {
		return "", err
	}
	var tmpRnd [8]byte
	if _, err := rand.Read(tmpRnd[:]); err != nil {
		return "", err
	}
	tmpPath := filepath.Join(meshDir, ".default-island."+hex.EncodeToString(tmpRnd[:])+".tmp")
	tf, err := cli.CreatePrivateFile(tmpPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(tmpPath) }()
	_, werr := tf.WriteString(nw + "\n")
	serr := tf.Sync()
	cerr := tf.Close()
	if werr != nil {
		return "", werr
	}
	if serr != nil {
		return "", serr
	}
	if cerr != nil {
		return "", cerr
	}
	// Publish atomically & exclusively via hard link so concurrent launches never observe a partial/0-byte file.
	if err := os.Link(tmpPath, path); err == nil {
		return nw, nil
	} else if errors.Is(err, os.ErrExist) {
		cur, exists, rerr := readValidatedDefaultIsland(path)
		if rerr != nil {
			return "", rerr
		}
		if !exists {
			return "", cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.IslandFileBadText, cli.Tilde(path)))
		}
		return cur, nil
	}
	// Fallback for filesystems without hard links: exclusive create with retry-on-empty for racing readers.
	f, err := cli.CreatePrivateFile(path)
	if errors.Is(err, os.ErrExist) {
		for i := 0; i < 10; i++ {
			cur, exists, rerr := readValidatedDefaultIsland(path)
			if rerr == nil && exists {
				return cur, nil
			}
			time.Sleep(10 * time.Millisecond)
		}
		cur, _, rerr := readValidatedDefaultIsland(path)
		if rerr != nil {
			return "", rerr
		}
		return cur, nil
	}
	if err != nil {
		return "", err
	}
	_, werr = f.WriteString(nw + "\n")
	cerr = f.Close()
	if werr != nil {
		return "", werr
	}
	if cerr != nil {
		return "", cerr
	}
	return nw, nil
}

// sockPathRefusal is amdx's _launch_sock_path_check: cli.WinSockPathRefusal for the island this launch will use, only
// looked up (nothing is made, repaired or said: resolveIslandForLaunch does that). One that isn't made yet, or can't be
// used, counts with the default's length. Always nil off Windows.
func sockPathRefusal(configPath string, env []string) error {
	if !cli.Win() {
		return nil
	}
	if env == nil {
		env = os.Environ()
	}
	isl, err := resolveConfigIsland(configPath, env)
	if err != nil {
		return nil // said by the launch itself
	}
	if isl == "" {
		raw, _ := cli.ReadSmall(filepath.Join(cli.CfgDir(), "mesh", "default-island"))
		if isl = strings.TrimSpace(raw); !ipcIslandRE.MatchString(isl) {
			isl = ""
		}
	}
	return cli.WinSockPathRefusal(isl, pf.SockPathMax)
}

func envLookup(env []string, key string) string {
	for i := len(env) - 1; i >= 0; i-- {
		k, v, ok := strings.Cut(env[i], "=")
		if !ok {
			continue
		}
		if k == key || (cli.Win() && strings.EqualFold(k, key)) {
			return v
		}
	}
	return ""
}

func isExecutableRegularFile(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	if !cli.Win() && fi.Mode()&0o111 == 0 {
		return false
	}
	return true
}

func lookPathInEnv(name string, env []string) string {
	pathVal := envLookup(env, "PATH")
	if pathVal == "" {
		return ""
	}
	candidates := []string{name}
	if cli.Win() && filepath.Ext(name) == "" {
		exts := []string{".exe", ".cmd", ".bat"}
		if pe := strings.TrimSpace(envLookup(env, "PATHEXT")); pe != "" {
			var parsed []string
			for _, e := range strings.Split(pe, ";") {
				e = strings.TrimSpace(strings.ToLower(e))
				if e != "" && strings.HasPrefix(e, ".") {
					parsed = append(parsed, e)
				}
			}
			if len(parsed) > 0 {
				exts = parsed
			}
		}
		candidates = nil
		for _, e := range exts {
			candidates = append(candidates, name+e)
		}
	}
	for _, dir := range filepath.SplitList(pathVal) {
		if dir == "" || !filepath.IsAbs(dir) {
			continue
		}
		for _, cand := range candidates {
			p := filepath.Join(dir, cand)
			if isExecutableRegularFile(p) {
				return p
			}
		}
	}
	return ""
}

type cappedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	rem := c.max - c.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = c.buf.Write(p)
		} else {
			_, _ = c.buf.Write(p[:rem])
			c.truncated = true
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return len(p), nil
}

func probeProxyCapabilities(path string) (cli.Obj, error) {
	ctx, cancel := context.WithTimeout(context.Background(), proxyProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "mesh-capabilities")
	cmd.Stdin = nil
	out := &cappedBuffer{max: proxyProbeMaxOutByte}
	cmd.Stdout = out
	cmd.WaitDelay = proxyProbeWaitDelay
	if err := cmd.Run(); err != nil {
		return nil, cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.GoProxyBrokenText, cli.Tilde(path), cli.Clean(err.Error(), 200)))
	}
	if out.truncated {
		return nil, cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.GoProxyBrokenText, cli.Tilde(path), "mesh-capabilities"))
	}
	lines := strings.Split(strings.TrimSpace(out.buf.String()), "\n")
	v, err := cli.LoadsOrdered([]byte(strings.TrimSpace(lines[len(lines)-1])))
	c, ok := v.(cli.Obj)
	if err != nil || !ok {
		return nil, cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.GoProxyBrokenText, cli.Tilde(path), "mesh-capabilities"))
	}
	if cli.GetStr(c, "impl") != "go" {
		return nil, cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.GoProxyBrokenText, cli.Tilde(path), cli.CapsNotGoText))
	}
	return c, nil
}

func verifyProxyCapabilities(path string, caps cli.Obj, opts *Options, isMesh bool) error {
	if cli.GetStr(caps, "impl") != "go" {
		return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.GoProxyBrokenText, cli.Tilde(path), cli.CapsNotGoText))
	}
	hasMesh := func() bool {
		v, _ := caps.Get("mesh")
		arr, ok := v.([]any)
		if !ok {
			return false
		}
		for _, item := range arr {
			if s, ok := item.(string); ok && s == meshProtoVersion {
				return true
			}
		}
		return false
	}
	capTrue := func(k string) bool {
		v, _ := caps.Get(k)
		b, ok := v.(bool)
		return ok && b
	}
	if (isMesh || opts.HasCell) && !hasMesh() {
		return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.GoProxyBrokenText, cli.Tilde(path), fmt.Sprintf(TextProxyCapsLacksFmt, "mesh")))
	}
	if opts.HasCell && !capTrue("cell") {
		return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.GoProxyBrokenText, cli.Tilde(path), fmt.Sprintf(TextProxyCapsLacksFmt, "cell")))
	}
	if len(opts.MeshLanInterfaces) > 0 && !capTrue("lan_interface") {
		return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.GoProxyBrokenText, cli.Tilde(path), fmt.Sprintf(TextProxyCapsLacksFmt, "lan_interface")))
	}
	if opts.MeshPresenceNotices && !capTrue("presence_notices") {
		return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.GoProxyBrokenText, cli.Tilde(path), fmt.Sprintf(TextProxyCapsLacksFmt, "presence_notices")))
	}
	return nil
}

// resolveProxyBin locates a4sx-ipc-proxy: A4SX_IPC_PROXY_BIN (from baseEnv), then sibling of
// the running executable (matching attachcmd.goProxyPath), then absolute PATH lookup from baseEnv.
// Verifies regular file, POSIX executable bit, and mesh-capabilities (`impl == "go"` + required caps).
// Fails closed with GoProxyMissingText / GoProxyBrokenText when missing or invalid.
func resolveProxyBin(explicitBin, exePath string, baseEnv []string, opts *Options, isMesh bool, probe func(string) (cli.Obj, error)) (string, error) {
	if probe == nil {
		probe = probeProxyCapabilities
	}
	name := "a4sx-ipc-proxy"
	if cli.Win() {
		name += ".exe"
	}
	var resolved string
	switch {
	case explicitBin != "":
		if !isExecutableRegularFile(explicitBin) {
			return "", cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.GoProxyMissingText, cli.Tilde(explicitBin)))
		}
		resolved = explicitBin
	case strings.TrimSpace(envLookup(baseEnv, "A4SX_IPC_PROXY_BIN")) != "":
		raw := strings.TrimSpace(envLookup(baseEnv, "A4SX_IPC_PROXY_BIN"))
		p, err := filepath.Abs(raw)
		if err != nil {
			p = raw
		}
		if !isExecutableRegularFile(p) {
			return "", cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.GoProxyMissingText, cli.Tilde(p)))
		}
		resolved = p
	default:
		exe := exePath
		if exe == "" {
			exe, _ = os.Executable()
		}
		if exe != "" {
			if target, rerr := filepath.EvalSymlinks(exe); rerr == nil && target != "" {
				exe = target
			}
		}
		sib := ""
		if exe != "" {
			sib = filepath.Join(filepath.Dir(exe), name)
			if isExecutableRegularFile(sib) {
				resolved = sib
			}
		}
		if resolved == "" {
			resolved = lookPathInEnv(name, baseEnv)
		}
		if resolved == "" {
			want := sib
			if want == "" {
				want = name
			}
			return "", cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.GoProxyMissingText, cli.Tilde(want)))
		}
	}
	caps, err := probe(resolved)
	if err != nil {
		return "", err
	}
	if err := verifyProxyCapabilities(resolved, caps, opts, isMesh); err != nil {
		return "", err
	}
	return resolved, nil
}

func claudeNotFoundErr(why string) error {
	sep := " "
	if strings.Contains(why, "\n") {
		sep = "\n"
	}
	return cli.Exit(cli.Prog + ": " + why + sep + TextClaudeNothingStarted)
}

func claudeMissingErr() error {
	shell, installCmd := "", TextClaudeInstallUnix
	if cli.Win() {
		shell, installCmd = " in PowerShell", TextClaudeInstallWin
	}
	why := cli.Format(TextClaudeMissingFmt, "name", "Claude Code", "prog", cli.Prog, "shell", shell) +
		"\n\n  " + installCmd + "\n\n" +
		cli.Format(TextClaudePointFmt, "prog", cli.Prog, "key", "harness.claude_path", "program", "claude")
	return claudeNotFoundErr(why)
}

func configClaudePath(cfgPath string, baseEnv []string) (string, error) {
	p := strings.TrimSpace(cfgPath)
	explicit := p != ""
	if !explicit {
		if envCfg := strings.TrimSpace(envLookup(baseEnv, cli.EnvPrefix+"CONFIG")); envCfg != "" {
			p = expandHomePath(envCfg)
			explicit = true
		}
	} else {
		p = expandHomePath(p)
	}
	if p == "" {
		p = cli.ConfigPath()
	}
	raw, err := cli.ReadRegularText(p, 16<<20)
	if errors.Is(err, os.ErrNotExist) {
		if explicit {
			return "", claudeNotFoundErr(fmt.Sprintf("%s not found", cli.Clean(cli.Tilde(p), 200)))
		}
		return "", nil
	}
	if err != nil {
		return "", claudeNotFoundErr(cli.Clean(err.Error(), 200))
	}
	v, err := cli.LoadsOrdered([]byte(strings.TrimPrefix(raw, "\ufeff")))
	if err != nil {
		return "", claudeNotFoundErr(fmt.Sprintf(cli.ConfigNotJSONText, cli.Clean(cli.Tilde(p), 200)))
	}
	if _, ok := v.(cli.Obj); !ok {
		return "", claudeNotFoundErr(fmt.Sprintf(cli.ConfigNotJSONText, cli.Clean(cli.Tilde(p), 200)))
	}
	hv, hasH := cli.Get(v, "harness")
	if !hasH || hv == nil {
		return "", nil
	}
	if _, ok := hv.(cli.Obj); !ok {
		return "", claudeNotFoundErr(cli.Format(TextClaudeBadConfigFmt, "path", cli.Clean(fmt.Sprint(hv), 200), "prog", cli.Prog))
	}
	cv, hasCP := cli.Get(hv, "claude_path")
	if !hasCP || cv == nil {
		return "", nil
	}
	s, ok := cv.(string)
	if !ok {
		return "", claudeNotFoundErr(cli.Format(TextClaudeBadConfigFmt, "path", cli.Clean(fmt.Sprint(cv), 200), "prog", cli.Prog))
	}
	return strings.TrimSpace(s), nil
}

func expandHomePath(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || (cli.Win() && strings.HasPrefix(p, `~\`)) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// resolveClaudeBin resolves the Claude Code binary to an absolute path up front before
// minting or writing any overlay, matching Python's _claude_cmd precedence:
// explicitBin (tests) -> A4SX_CLAUDE -> config harness.claude_path -> PATH.
func resolveClaudeBin(explicitBin, cfgPath string, baseEnv []string) (string, error) {
	if explicitBin != "" {
		if strings.ContainsAny(explicitBin, `/\`) {
			p, err := filepath.Abs(explicitBin)
			if err != nil {
				p = explicitBin
			}
			if !isExecutableRegularFile(p) {
				return "", claudeMissingErr()
			}
			return p, nil
		}
		if lp := lookPathInEnv(explicitBin, baseEnv); lp != "" {
			return lp, nil
		}
		return "", claudeMissingErr()
	}
	if raw := strings.TrimSpace(envLookup(baseEnv, "A4SX_CLAUDE")); raw != "" {
		p := expandHomePath(raw)
		if !filepath.IsAbs(p) {
			return "", claudeNotFoundErr(cli.Format(TextClaudeRelativeEnvFmt, "var", "A4SX_CLAUDE", "path", cli.Clean(p, 200), "prog", cli.Prog))
		}
		if !isExecutableRegularFile(p) {
			unset := "unset A4SX_CLAUDE"
			if cli.Win() {
				unset = "Remove-Item Env:A4SX_CLAUDE"
			}
			why := cli.Format(TextClaudeBadEnvFmt, "var", "A4SX_CLAUDE", "path", cli.Clean(cli.Tilde(p), 200), "prog", cli.Prog) + " " +
				cli.Format(TextClaudeBadEnvUnsetFmt, "var", "A4SX_CLAUDE", "cmd", unset, "prog", cli.Prog)
			return "", claudeNotFoundErr(why)
		}
		return p, nil
	}
	cfgVal, err := configClaudePath(cfgPath, baseEnv)
	if err != nil {
		return "", err
	}
	if cfgVal != "" {
		p := expandHomePath(cfgVal)
		if !filepath.IsAbs(p) || !isExecutableRegularFile(p) {
			return "", claudeNotFoundErr(cli.Format(TextClaudeBadConfigFmt, "path", cli.Clean(cli.Tilde(p), 200), "prog", cli.Prog))
		}
		return p, nil
	}
	if lp := lookPathInEnv("claude", baseEnv); lp != "" {
		return lp, nil
	}
	return "", claudeMissingErr()
}

func isBatchShim(path string) bool {
	low := strings.ToLower(path)
	return strings.HasSuffix(low, ".cmd") || strings.HasSuffix(low, ".bat")
}

func validateCmdShimArgv(argv []string) error {
	for _, a := range argv {
		if strings.ContainsAny(a, cmdShimUnsafeChars) {
			return cli.Exit(fmt.Sprintf(TextCmdShimUnsafeArgFmt, cli.Prog, cli.Clean(a, 64)))
		}
	}
	return nil
}

// openProxyLog opens the proxy's stderr log for a launch (#3258): a regular file of ProxyStderrLogMax bytes or more
// first becomes <log>.1 (replacing the older copy), as amdx's _rproxy_file_log. Only here, before the proxy starts;
// a reader that follows the log (cell diagnose) reads whichever file is there. A failed rename (Windows: an old
// proxy still holds the file) keeps appending to it.
func openProxyLog(path string) (*os.File, error) {
	if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0 && !pf.IsReparsePoint(path) && fi.Size() >= ProxyStderrLogMax {
		_ = renameLog(path, path+".1")
	}
	return openPrivateLogAppend(path)
}

// ProxyStderrLogMax: #3258: bytes; at launch one rotation to <log>.1, so at most ~2 MiB on disk.
const ProxyStderrLogMax = 1 << 20

// renameLog is os.Rename (a test makes it fail, as Windows does for a file another process holds open).
var renameLog = os.Rename

func openPrivateLogAppend(path string) (*os.File, error) {
	if path == "" {
		return nil, os.ErrInvalid
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := ensurePrivateStateDir(dir); err != nil {
			return nil, err
		}
	}
	f, err := pf.OpenNoFollow(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if fi, serr := f.Stat(); serr != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New(TextLogNotRegular)
	}
	return f, nil
}
func Run(args []string, s cli.Streams) int { return RunWithDeps(args, s, Deps{Stdin: os.Stdin}) }

func RunWithDeps(args []string, s cli.Streams, deps Deps) int {
	noted := false
	deps.noted = &noted
	rc := runCell(args, s, deps)
	own := args
	if i := slices.Index(args, "--"); i >= 0 {
		own = args[:i]
	}
	if slices.Contains(own, holdWindowFlag) && deps.window() && !noted { // also after a refusal of the options
		if s.Err != nil {
			fmt.Fprint(s.Err, TextHoldWindow)
		}
		_, _ = bufio.NewReader(deps.Stdin).ReadString('\n')
	}
	return rc
}

// window reports whether this start has a terminal for itself and the person.
func (d Deps) window() bool { return d.Terminal != nil && d.Stdin != nil && d.Terminal() }

func runCell(args []string, s cli.Streams, deps Deps) int {
	exitMsg := func(err error) int {
		var x *cli.ExitError
		if errors.As(err, &x) {
			return cli.Finish(s, 0, err)
		}
		return cli.Finish(s, 0, cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, err.Error())))
	}
	goos := deps.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	opts, err := ParseFlagsForOS(args, goos)
	if err != nil {
		var ue *cli.UsageError
		if errors.As(err, &ue) {
			if s.Err != nil {
				fmt.Fprintln(s.Err, ue.Error())
			}
			return 2
		}
		return cli.Finish(s, 0, err)
	}
	WarnIgnoredFlags(s.Err, opts)
	if !opts.HasCell {
		return cli.Finish(s, 0, exitFmt(TextNeedCellFlag))
	}
	if !opts.Explain && !deps.SkipProxy && opts.IPCProxy != "off" { // Windows: before anything is made (the cell list too)
		if err := sockPathRefusal(opts.ConfigPath, deps.Env); err != nil {
			return exitMsg(err)
		}
	}
	byCode := isCode(opts.Cell)
	var cell *cli.Cell
	var store storeCell
	if byCode {
		store, err = takeCode(opts, s, deps)
		cell = &cli.Cell{StoredCell: cli.StoredCell{MeshID: "-"}} // a code is always for a cell in a mesh
	} else {
		cell, err = ResolveStoredCell(opts, s)
	}
	if err != nil {
		return cli.Finish(s, 0, err)
	}
	baseEnv := deps.Env
	if baseEnv == nil {
		baseEnv = os.Environ()
	}
	cwd, nowFn := deps.Cwd, deps.Now
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	explain := func() int {
		island, err := resolveIslandForLaunch(opts.ConfigPath, baseEnv, false)
		if err != nil {
			return cli.Finish(s, 0, err)
		}
		if strings.EqualFold(strings.TrimSpace(opts.Harness), "opencode") {
			stateDir := filepath.Join(cli.StateA4sx(), "agents", cell.Name)
			fmt.Fprint(s.Out, FormatExplain(opts, cell, island, stateDir, "", "", false))
			return 0
		}
		explainSandbox := !opts.NoSandbox && !opts.MeshReducedIsolation && goos != "windows" && goos != "darwin"
		fmt.Fprint(s.Out, FormatExplain(opts, cell, island, filepath.Join(cli.StateHome(), cli.BrandSlug, "harness", cell.Name, "claude"), "", opts.Upstream, explainSandbox))
		return 0
	}
	if opts.Explain && !byCode {
		return explain()
	}
	if opts.Harness == "opencode" {
		if opts.Explain {
			return explain()
		}
		return runOpenCodeCell(opts, cell, s, deps, baseEnv, byCode, store, goos)
	}
	isMesh := cell.MeshID != ""
	if isMesh && !byCode {
		if _, err := ResolveMeshRegistryURL(cell); err != nil {
			return cli.Finish(s, 0, err)
		}
	}
	claudeBin, err := resolveClaudeBin(deps.ClaudeBin, opts.ConfigPath, baseEnv)
	if err != nil {
		return cli.Finish(s, 0, err)
	}
	var pbin string
	if !deps.SkipProxy && opts.IPCProxy != "off" {
		pbin, err = resolveProxyBin(deps.ProxyBin, deps.ExePath, baseEnv, opts, isMesh, deps.ProxyProbe)
		if err != nil {
			return cli.Finish(s, 0, err)
		}
	}
	// Run platform isolation checks BEFORE ResolveDefaultIsland so refused macOS launches
	// never create default-island on disk ("Nothing was stored.").
	sandbox, reducedWarn, err := resolvePlatformIsolation(goos, opts, cell)
	if err != nil {
		return cli.Finish(s, 0, err)
	}
	cfgUnreadable := false
	launchCfg, err := loadLaunchConfig(opts.ConfigPath, baseEnv)
	if err != nil {
		explicitCfg := strings.TrimSpace(opts.ConfigPath) != "" || strings.TrimSpace(envLookup(baseEnv, cli.EnvPrefix+"CONFIG")) != ""
		if explicitCfg || strings.Contains(err.Error(), IpcWritesKey) {
			return cli.Finish(s, 0, err)
		}
		cfgUnreadable = true
		launchCfg = nil
	}
	started, stopped := false, (*startStop)(nil)
	if byCode { // whatever can refuse without the key has had its say: only now is a code read and spent
		if _, err = resolveIslandForLaunch(opts.ConfigPath, baseEnv, false); err != nil { // creates nothing yet
			return cli.Finish(s, 0, err)
		}
		notStarted := func() {
			if !started && s.Err != nil {
				fmt.Fprintln(s.Err, notStartedLine(cell, opts))
			}
		}
		stopped = &startStop{end: func(status int) { notStarted(); os.Exit(status) }}
		defer stopped.started()
		if cell, err = newCellByCode(opts, s, store, goos, stopped.catch); cell == nil {
			return cli.Finish(s, 0, err)
		}
		defer notStarted()
		if err != nil { // stopped, just after the cell was stored
			return cli.Finish(s, 0, err)
		}
		stopped.letGo()
		if err = asRefusal(cell, opts); err != nil {
			return cli.Finish(s, 0, err)
		}
		if sandbox, reducedWarn, err = resolvePlatformIsolation(goos, opts, cell); err != nil { // its mesh is known now
			return cli.Finish(s, 0, err)
		}
		if reducedWarn != "" && !reducedNoticeDue() {
			reducedWarn = ""
		}
	}
	island, err := resolveIslandForLaunch(opts.ConfigPath, baseEnv, true)
	if err != nil {
		return cli.Finish(s, 0, err)
	}
	lock, err := AcquireLaunchLock(cell.Name, island, cell)
	if err != nil {
		return cli.Finish(s, 0, err)
	}
	defer lock.Release()
	overlay := filepath.Join(cli.StateHome(), cli.BrandSlug, "harness", cell.Name, "claude")
	move, err := goToLastFolder(opts, cell, overlay, cwd)
	if err != nil {
		return cli.Finish(s, 0, err)
	}
	if move.cwd != cwd {
		baseEnv, cwd = keepPaths(opts, baseEnv, cwd), move.cwd
	}
	refused := func(err error) int {
		if noteRefusal(cell.Name, cell.InstanceID, err, nowFn()) && deps.noted != nil {
			*deps.noted = true
		}
		return cli.Finish(s, 0, err)
	}
	if err := startsAsAllowed(opts, cell, cwd, overlay, sandbox); err != nil {
		return refused(err)
	}
	var mint *MintResult
	var apiProxy *localapi.Proxy
	port, secret, upstreamK, stateDir, proxyArgv := 0, "", "", AgentStateDir(cell.Name), []string(nil)
	if !opts.LocalLogin && !cell.LocalLogin {
		if mint, err = MintRouterToken(cell, "", nowFn); err != nil {
			return cli.Finish(s, 0, err)
		}
		if mint.Outcome == MintOK {
			if apiProxy, err = StartLocalAPI(mint, cell, stateDir, nowFn); err != nil {
				return exitMsg(err)
			}
			defer func() { _ = apiProxy.Close() }()
			port, secret, upstreamK = apiProxy.Port(), apiProxy.Secret(), mint.Token
		}
	}
	aid, shortID := cell.InstanceID, cell.InstanceID[:min(12, len(cell.InstanceID))]
	if !deps.SkipProxy && opts.IPCProxy != "off" {
		if pbin == "" {
			return cli.Finish(s, 0, cli.Exit(cli.Prog+": "+fmt.Sprintf(cli.GoProxyMissingText, "a4sx-ipc-proxy")))
		}
		aid, shortID, err = proxyIdentityWithTimeout(pbin, cell.Name, island, stateDir, baseEnv, deps.IdentityTimeout)
		if err != nil {
			return cli.Finish(s, 0, cli.Exit(fmt.Sprintf(TextProxyNotStartedStopFmt, cli.Clean(err.Error(), 200))))
		}
	}
	ov, err := SetupOverlayForCell(cell.Name, aid, shortID, cwd, cell.InstanceID)
	if err != nil {
		return exitMsg(err)
	}
	senderDir, headless := filepath.Join(stateDir, SenderNoticesDir), IsHeadless(opts.Passthrough)
	allCells := cli.CellsListRW(cli.Streams{Out: io.Discard, Err: io.Discard}, false)
	sg := ResolveSelfGuard(*cell, launchCfg, cfgUnreadable, allCells)
	aa := resolveAutoAllow(opts, cell, launchCfg, isMesh, cwd, ov.Overlay)
	spath, err := WriteSettings(SettingsOptions{
		Overlay: ov.Overlay, Name: cell.Name, Island: island, Port: port, Secret: secret, ConfigPath: opts.ConfigPath,
		Cwd: cwd, Sandbox: sandbox, Mesh: isMesh, Cfg: launchCfg,
		AutoAllowMessages: aa.Active,
		Headless:          headless, SelfGuardOff: !sg.On, CfgFilesFree: sg.CfgFilesFree(),
		SelfGuardEnvOn: sg.On, SenderDir: senderDir, ExePath: deps.ExePath,
	})
	if err != nil {
		return exitMsg(err)
	}
	resumeExtra, resumeSID, resumeNotice := DecideResumeArgs(opts, cell, ov.Overlay, cwd)
	if move.line != "" {
		resumeNotice = move.line
	}
	if move.fresh {
		resumeExtra, resumeSID = nil, ""
	}
	if resumeNotice != "" && s.Err != nil {
		fmt.Fprintf(s.Err, "%s: %s\n", cli.Prog, resumeNotice)
	}
	if s.Err != nil {
		sayOwnFolders(s.Err, cell, cwd)
		SaySelfGuard(s.Err, *cell, cwd, sg)
		sayAutoAllowNotice(s.Err, aa, isMesh, cell, cwd, launchCfg)
	}
	rest := append(append(namedModeArgs(opts, cwd, ov.Overlay), resumeExtra...), opts.Passthrough...)
	if opts.Model != "" {
		rest = append([]string{"--model", opts.Model}, rest...)
	} else if mint != nil && mint.Model != "" {
		rest = append([]string{"--model", mint.Model}, rest...)
	}
	promptArgs, rest, err := PrepareCellPromptArgs(ov.Overlay, CellPromptInput{IsMesh: isMesh, CellName: cell.Name, AgentName: cell.Name, MeshName: cell.MeshName, MeshID: cell.MeshID}, rest)
	if err != nil {
		return exitMsg(err)
	}
	tier := map[bool]string{true: "sandbox", false: "reduced"}[sandbox]
	hargv := append(append(append([]string{claudeBin, "--settings", spath}, promptArgs...), WinMessagingArgs(append([]string{claudeBin}, rest...), deps.MessagingPipe)...), rest...)
	if cli.Win() && isBatchShim(claudeBin) {
		if err := validateCmdShimArgv(hargv); err != nil {
			return cli.Finish(s, 0, err)
		}
	}
	if !deps.SkipProxy && opts.IPCProxy != "off" {
		if pbin == "" {
			return cli.Finish(s, 0, cli.Exit(cli.Prog+": "+fmt.Sprintf(cli.GoProxyMissingText, "a4sx-ipc-proxy")))
		}
		proxyArgv = BuildProxyArgv(pbin, cell, opts, island, ov, stateDir, spath, senderDir, tier)
	}
	if older := ccplugin.OlderPluginOnce(); older != "" && s.Err != nil {
		fmt.Fprintf(s.Err, "%s: warning: %s\n", cli.Prog, older)
	}
	if !headless {
		meshcmd.SayTwoRulesFiles(s, island)
	}
	watch, snap := NewSessionWatch(ov.Overlay, nowFn()), DiagnoseSnapshot{Cell: cell.Name, MeshID: cell.MeshID, MeshName: cell.MeshName, Tier: tier}
	var record StartRecord
	chatIs := func(chat string) { // a hard stop leaves what was written down last
		if started && record.Chat != chat {
			now := record
			if now.Chat = chat; saveLastStart(cell.Name, cell.InstanceID, now) == nil {
				record = now
			}
		}
	}
	onTick := func() {
		watch.SaveRunning(cell.Name, cell.InstanceID, cwd)
		chatIs(map[bool]string{false: ChatUnknown}[watch.Known()])
	}
	if err := startsAsAllowed(opts, cell, cwd, ov.Overlay, sandbox); err != nil { // again: since the first look, a4sx has waited for the server
		return refused(err)
	}
	_ = WriteDiagnoseSnapshot(ov.Overlay, snap) // not before: after a refusal the last start is still the one before (ThisLaunchWasLast)
	if headless {
		onTick = watch.Poll
	} else if !move.fresh { // else the conversation that can't be continued now stays, until somebody types in the new one
		if opts.HasResume { // the person's own word: not known yet to be this cell's conversation
			resumeSID = ""
		}
		_ = saveStart(cell.Name, cell.InstanceID, resumeSID, cwd)
	}
	if reducedWarn != "" && s.Err != nil {
		fmt.Fprintf(s.Err, "%s: %s\n", cli.Prog, reducedWarn)
		if byCode {
			reducedNoticeShown()
		}
	}
	chatBefore := ""
	if r := LastStart(cell.Name, cell.InstanceID); r != nil {
		chatBefore = r.Chat
	}
	record = startRecord(opts, cell, cwd, ov.Overlay, baseEnv, sandbox, deps.window(), nowFn())
	record.Chat = ChatUnknown // until Claude Code has said which one it is
	if len(proxyArgv) > 0 {
		registry, _ := pf.DefaultRegistry(island)
		waitForOldProxy(registry, cell.Name)
	}
	rc, err := Supervise(SuperviseConfig{HarnessArgv: hargv, HarnessEnv: BuildChildEnv(baseEnv, ov.Overlay, ov.Hrun, port, secret, upstreamK, isMesh, opts.Env), ProxyArgv: proxyArgv, ProxyEnv: BuildProxyEnv(baseEnv, upstreamK, secret), ProxyLogPath: filepath.Join(stateDir, ProxyStderrLogFile), NoticesLogPath: filepath.Join(stateDir, LaunchNoticesLog), KeyFilePath: map[bool]string{true: cell.Key}[isMesh && len(proxyArgv) > 0], RequireProxy: !deps.SkipProxy && opts.IPCProxy != "off", Stdin: deps.Stdin, Streams: s, GraceTimeout: deps.GraceTimeout, Secrets: []string{secret, upstreamK}, BeforeHarness: stopped.starting, StopAsked: stopped.started, OnEnding: lock.Ending, OnHarnessStart: func(pid int) {
		started = true
		watch.SetHarnessPID(pid)
		snap.HarnessPID = pid
		_ = WriteDiagnoseSnapshot(ov.Overlay, snap)
		if !headless { // a scripted -p run isn't a start that anybody wants back
			_ = saveLastStart(cell.Name, cell.InstanceID, record)
		}
		if ccattach.IIDRE.MatchString(cell.InstanceID) {
			ccattach.StopMark(cell.InstanceID, false)
		}
		_ = orchestrator.UpsertHostManifestTarget("", orchestrator.HostManifestTarget{
			InstanceID: cell.InstanceID,
			CellName:   cell.Name,
			Harness:    cli.CellAttachHarness,
		})
	}, OnProxyStart: func(pid int) { snap.ProxyPID = pid; _ = WriteDiagnoseSnapshot(ov.Overlay, snap) }, OnProxyExit: func(code int) {
		snap.ProxyExit = &code // the mesh tools read it: they say then that nothing is sent or received
		_ = WriteDiagnoseSnapshot(ov.Overlay, snap)
	}, OnTick: onTick, StopCh: deps.StopCh})
	if err != nil {
		return exitMsg(err)
	}
	if apiProxy != nil {
		_ = apiProxy.Close()
	}
	if sid := watch.ResolveSID(cwd); !headless {
		if sid != "" {
			_ = SaveLastSession(cell.Name, cell.InstanceID, sid, cwd)
		}
		switch {
		case sid != "" || watch.Known():
			chatIs("")
		case !watch.MayGoOn(rc) && watch.Untouched():
			chatIs(chatBefore)
		}
		if s.Err != nil {
			for _, ln := range FormatResumeLines(cell.Name, opts.RawArgs, sid, cli.Win()) {
				fmt.Fprintln(s.Err, ln)
			}
		}
	}
	return rc
}
