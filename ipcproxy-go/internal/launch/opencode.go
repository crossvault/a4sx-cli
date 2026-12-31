package launch

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	openCodeServerReadyTimeout = 20 * time.Second
	openCodeAttachReadyTimeout = 20 * time.Second
)

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return false
	}
	h := u.Hostname()
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func resolveOpenCodeBin(baseEnv []string) (string, error) {
	if raw := strings.TrimSpace(envLookup(baseEnv, "OPENCODE_BIN")); raw != "" {
		p, err := filepath.Abs(raw)
		if err != nil {
			p = raw
		}
		if isExecutableRegularFile(p) {
			return p, nil
		}
		return "", cli.Exit(fmt.Sprintf("%s: OPENCODE_BIN not found or not executable: %s", cli.Prog, cli.Clean(p, 200)))
	}
	name := "opencode"
	if runtime.GOOS == "windows" {
		name = "opencode.exe"
	}
	if p := lookPathInEnv(name, baseEnv); p != "" {
		return p, nil
	}
	if runtime.GOOS == "windows" {
		if p := lookPathInEnv("opencode", baseEnv); p != "" {
			return p, nil
		}
	}
	home, _ := os.UserHomeDir()
	home = strings.TrimSpace(home)
	var cands []string
	if runtime.GOOS == "windows" {
		if home != "" {
			cands = append(cands,
				filepath.Join(home, ".opencode", "bin", "opencode.exe"),
				filepath.Join(home, ".local", "bin", "opencode.exe"),
			)
		}
		if local := strings.TrimSpace(envLookup(baseEnv, "LOCALAPPDATA")); local != "" {
			cands = append(cands, filepath.Join(local, "Microsoft", "WinGet", "Links", "opencode.exe"))
		}
	} else if home != "" {
		cands = append(cands,
			filepath.Join(home, ".opencode", "bin", "opencode"),
			filepath.Join(home, ".local", "bin", "opencode"),
			"/opt/homebrew/bin/opencode",
			"/usr/local/bin/opencode",
		)
	}
	for _, c := range cands {
		if isExecutableRegularFile(c) {
			return c, nil
		}
	}
	return "", cli.Exit(cli.Prog + ": opencode executable not found (set OPENCODE_BIN or install opencode).")
}

func resolveOpenCodeProxyBin(deps Deps, baseEnv []string) (string, error) {
	if strings.TrimSpace(deps.ProxyBin) != "" {
		if isExecutableRegularFile(deps.ProxyBin) {
			return deps.ProxyBin, nil
		}
		return "", cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, fmt.Sprintf(cli.GoProxyMissingText, cli.Tilde(deps.ProxyBin))))
	}
	if raw := strings.TrimSpace(envLookup(baseEnv, "A4SX_IPC_PROXY_BIN")); raw != "" {
		p, err := filepath.Abs(raw)
		if err != nil {
			p = raw
		}
		if isExecutableRegularFile(p) {
			return p, nil
		}
		return "", cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, fmt.Sprintf(cli.GoProxyMissingText, cli.Tilde(p))))
	}
	name := "a4sx-ipc-proxy"
	if runtime.GOOS == "windows" {
		name = "a4sx-ipc-proxy.exe"
	}
	exe := deps.ExePath
	if exe == "" {
		exe, _ = os.Executable()
	}
	if exe != "" {
		if t, err := filepath.EvalSymlinks(exe); err == nil && t != "" {
			exe = t
		}
		sib := filepath.Join(filepath.Dir(exe), name)
		if isExecutableRegularFile(sib) {
			return sib, nil
		}
	}
	if p := lookPathInEnv(name, baseEnv); p != "" {
		return p, nil
	}
	return "", cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, fmt.Sprintf(cli.GoProxyMissingText, name)))
}

func pickFreeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func randomHexToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func setOrReplaceEnv(env []string, key, val string) []string {
	prefix := key + "="
	up := strings.ToUpper(key)
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if ok && strings.ToUpper(k) == up {
			continue
		}
		out = append(out, kv)
	}
	return append(out, prefix+val)
}

func openCodeHTTPRequest(ctx context.Context, method, fullURL, user, pass string, body []byte) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if pass != "" {
		if user == "" {
			user = "opencode"
		}
		req.SetBasicAuth(user, pass)
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, data, err
}

func checkOpenCodeAlive(exited <-chan error) (bool, error) {
	if exited == nil {
		return false, nil
	}
	select {
	case err := <-exited:
		if err != nil {
			return true, fmt.Errorf("opencode serve exited early: %w", err)
		}
		return true, errors.New("opencode serve exited early")
	default:
		return false, nil
	}
}

func waitOpenCodeServer(sigCtx context.Context, serverURL, user, pass string, timeout time.Duration, exited <-chan error) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if sigCtx != nil {
			select {
			case <-sigCtx.Done():
				return sigCtx.Err()
			default:
			}
		}
		if done, err := checkOpenCodeAlive(exited); done {
			return err
		}
		baseCtx := sigCtx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		ctx, cancel := context.WithTimeout(baseCtx, 2*time.Second)
		sc, _, err := openCodeHTTPRequest(ctx, http.MethodGet, strings.TrimRight(serverURL, "/")+"/api/info", user, pass, nil)
		cancel()
		if err == nil && sc == http.StatusOK {
			if done, aerr := checkOpenCodeAlive(exited); done {
				return aerr
			}
			return nil
		}
		if sigCtx != nil {
			t := time.NewTimer(150 * time.Millisecond)
			select {
			case <-sigCtx.Done():
				t.Stop()
				return sigCtx.Err()
			case <-t.C:
			}
		} else {
			time.Sleep(150 * time.Millisecond)
		}
	}
	return fmt.Errorf("timed out waiting for opencode serve at %s", serverURL)
}

func createOpenCodeSession(sigCtx context.Context, serverURL, user, pass string) (string, error) {
	baseCtx := sigCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, 10*time.Second)
	defer cancel()
	sc, data, err := openCodeHTTPRequest(ctx, http.MethodPost, strings.TrimRight(serverURL, "/")+"/api/session", user, pass, []byte(`{}`))
	if err != nil {
		return "", fmt.Errorf("create opencode session: %w", err)
	}
	if sc < 200 || sc >= 300 {
		return "", fmt.Errorf("create opencode session: HTTP %d", sc)
	}
	var wrap struct {
		ID   string `json:"id"`
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &wrap); err != nil {
		return "", fmt.Errorf("parse opencode session response: %w", err)
	}
	if strings.TrimSpace(wrap.Data.ID) != "" {
		return strings.TrimSpace(wrap.Data.ID), nil
	}
	if strings.TrimSpace(wrap.ID) != "" {
		return strings.TrimSpace(wrap.ID), nil
	}
	return "", errors.New("opencode session response missing id")
}

func waitAttachReady(sigCtx context.Context, attachDir, instanceID string, timeout time.Duration, exited <-chan error) error {
	attachPath := filepath.Join(attachDir, "cells", instanceID+".json")
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if sigCtx != nil {
			select {
			case <-sigCtx.Done():
				return sigCtx.Err()
			default:
			}
		}
		select {
		case err := <-exited:
			if err != nil {
				return fmt.Errorf("a4sx-ipc-proxy exited early: %w", err)
			}
			return errors.New("a4sx-ipc-proxy exited early")
		default:
		}
		if fi, err := os.Stat(attachPath); err == nil && !fi.IsDir() && fi.Size() > 2 {
			return nil
		}
		if sigCtx != nil {
			t := time.NewTimer(150 * time.Millisecond)
			select {
			case <-sigCtx.Done():
				t.Stop()
				return sigCtx.Err()
			case <-t.C:
			}
		} else {
			time.Sleep(150 * time.Millisecond)
		}
	}
	return fmt.Errorf("timed out waiting for proxy attach file %s", attachPath)
}

type managedProc struct {
	cmd      *exec.Cmd
	exited   chan error
	done     bool
	stopTree func()
}

func startManagedProc(cmd *exec.Cmd) (*managedProc, error) {
	onStarted, stopTree := prepareOpenCodeCmd(cmd)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	onStarted()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	return &managedProc{
		cmd:      cmd,
		exited:   exited,
		stopTree: stopTree,
	}, nil
}

func (p *managedProc) stop(grace time.Duration) {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	if p.stopTree != nil {
		p.stopTree()
	} else {
		forceKillOpenCodeCmd(p.cmd)
	}
	if p.done {
		return
	}
	if grace <= 0 {
		grace = 3 * time.Second
	}
	timer := time.NewTimer(grace)
	select {
	case <-p.exited:
		p.done = true
		timer.Stop()
	case <-timer.C:
		forceKillOpenCodeCmd(p.cmd)
		select {
		case <-p.exited:
			p.done = true
		case <-time.After(1 * time.Second):
		}
	}
}

// runOpenCodeCell starts OpenCode with a real `a4sx-ipc-proxy` (--harness-kind mcp-attach
// --harness opencode) AND automatic loopback `opencode serve` wake endpoint.
func runOpenCodeCell(opts *Options, cell *cli.Cell, s cli.Streams, deps Deps, baseEnv []string, byCode bool, store storeCell, goos string) int {
	exitErr := func(err error) int {
		var x *cli.ExitError
		if errors.As(err, &x) {
			return cli.Finish(s, 0, err)
		}
		return cli.Finish(s, 0, cli.Exit(cli.Prog+": "+err.Error()))
	}
	grace := deps.GraceTimeout
	if grace <= 0 {
		grace = DefaultGraceTimeout
	}

	// Validate loopback URL and resolve required binaries FIRST, BEFORE redeeming any one-time code.
	serverURL := strings.TrimSpace(envLookup(baseEnv, "A4SX_OPENCODE_SERVER_URL"))
	if serverURL == "" {
		serverURL = strings.TrimSpace(envLookup(baseEnv, "OPENCODE_SERVER_URL"))
	}
	if serverURL != "" && !isLoopbackURL(serverURL) {
		return exitErr(errors.New("A4SX_OPENCODE_SERVER_URL must be loopback-only"))
	}
	proxyBin, err := resolveOpenCodeProxyBin(deps, baseEnv)
	if err != nil {
		return exitErr(err)
	}
	ocBin := ""
	if serverURL == "" {
		ocBin, err = resolveOpenCodeBin(baseEnv)
		if err != nil {
			return exitErr(err)
		}
	}

	started := false
	notStarted := func() {}
	if !byCode {
		if cell == nil || cell.InstanceID == "" {
			return exitErr(errors.New("cell has no instance id"))
		}
		if strings.TrimSpace(cell.Key) == "" {
			return exitErr(errors.New("cell has no key file"))
		}
		if _, err := ResolveMeshRegistryURL(cell); err != nil {
			return exitErr(err)
		}
	} else {
		if _, err := resolveIslandForLaunch(opts.ConfigPath, baseEnv, false); err != nil {
			return exitErr(err)
		}
		notStarted = func() {
			if !started && cell != nil && s.Err != nil {
				fmt.Fprintln(s.Err, notStartedLine(cell, opts))
			}
		}
		stopped := &startStop{end: func(status int) { notStarted(); os.Exit(status) }}
		defer stopped.started()
		if cell, err = newCellByCode(opts, s, store, goos, stopped.catch); cell == nil {
			return exitErr(err)
		}
		defer notStarted()
		if err != nil {
			return exitErr(err)
		}
		stopped.letGo()
		if err = asRefusal(cell, opts); err != nil {
			return exitErr(err)
		}
		if cell.InstanceID == "" {
			return exitErr(errors.New("cell has no instance id"))
		}
		if strings.TrimSpace(cell.Key) == "" {
			return exitErr(errors.New("cell has no key file"))
		}
		if _, err := ResolveMeshRegistryURL(cell); err != nil {
			return exitErr(err)
		}
	}

	island, err := resolveIslandForLaunch(opts.ConfigPath, baseEnv, true)
	if err != nil {
		return exitErr(err)
	}
	lock, err := AcquireLaunchLock(cell.Name, island, cell)
	if err != nil {
		return exitErr(err)
	}
	defer lock.Release()

	regOrigin, err := ResolveMeshRegistryURL(cell)
	if err != nil {
		return exitErr(err)
	}
	keyFile := cell.Key
	if strings.TrimSpace(keyFile) == "" {
		return exitErr(errors.New("cell has no key file"))
	}

	user := strings.TrimSpace(envLookup(baseEnv, "OPENCODE_SERVER_USERNAME"))
	if user == "" {
		user = "opencode"
	}
	pass := envLookup(baseEnv, "OPENCODE_SERVER_PASSWORD")

	sigCtx, stopSignals := openCodeNotifySignals()
	defer stopSignals()

	var ocProc *managedProc
	var ocExited chan error
	if serverURL == "" {
		port, err := pickFreeLoopbackPort()
		if err != nil {
			return exitErr(fmt.Errorf("pick loopback port: %w", err))
		}
		if pass == "" {
			pass, err = randomHexToken(24)
			if err != nil {
				return exitErr(fmt.Errorf("generate opencode server secret: %w", err))
			}
		}
		serverURL = fmt.Sprintf("http://127.0.0.1:%d", port)
		ocEnv := setOrReplaceEnv(baseEnv, "OPENCODE_SERVER_USERNAME", user)
		ocEnv = setOrReplaceEnv(ocEnv, "OPENCODE_SERVER_PASSWORD", pass)
		ocEnv = ensureWinDefaultEnv(ocEnv, cli.Win())
		ocArgs := []string{"serve", "--hostname", "127.0.0.1", "--port", fmt.Sprintf("%d", port)}
		ocCmd := exec.Command(ocBin, ocArgs...)
		if deps.Cwd != "" {
			ocCmd.Dir = deps.Cwd
		}
		ocCmd.Env = ocEnv
		ocCmd.Stdout = s.Err
		ocCmd.Stderr = s.Err
		ocProc, err = startManagedProc(ocCmd)
		if err != nil {
			return exitErr(fmt.Errorf("start opencode serve: %w", err))
		}
		defer ocProc.stop(grace)
		ocExited = ocProc.exited
		if err := waitOpenCodeServer(sigCtx, serverURL, user, pass, openCodeServerReadyTimeout, ocExited); err != nil {
			return exitErr(err)
		}
	}

	sessionID := strings.TrimSpace(envLookup(baseEnv, "A4SX_OPENCODE_SESSION_ID"))
	if sessionID == "" {
		if done, err := checkOpenCodeAlive(ocExited); done {
			if ocProc != nil {
				ocProc.done = true
			}
			return exitErr(err)
		}
		sessionID, err = createOpenCodeSession(sigCtx, serverURL, user, pass)
		if err != nil {
			return exitErr(err)
		}
	}

	agentDir := filepath.Join(cli.StateA4sx(), "agents", cell.Name)
	pState := filepath.Join(agentDir, "p-state")
	pStateInner := filepath.Join(pState, "state")
	pCfg := filepath.Join(agentDir, "p-cfg")
	pRt := filepath.Join(agentDir, "p-rt")
	pSock := filepath.Join(agentDir, "p-sock")
	attachDir := strings.TrimSpace(envLookup(baseEnv, "A4SX_ATTACH_DIR"))
	if attachDir == "" {
		attachDir = filepath.Join(agentDir, "attach")
	}
	for _, d := range []string{pStateInner, pCfg, pRt, pSock, attachDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return exitErr(err)
		}
		if err := pf.SecureDir(d, cli.StateHome()); err != nil {
			return exitErr(fmt.Errorf("secure dir %s: %w", d, err))
		}
	}

	identPath := filepath.Join(pState, "identity.json")
	if _, err := os.Stat(identPath); errors.Is(err, os.ErrNotExist) {
		idCmd := exec.Command(proxyBin, "identity", "--agent", cell.Name, "--island", island, "--state", pStateInner)
		idCmd.Env = baseEnv
		if out, err := idCmd.CombinedOutput(); err != nil {
			return exitErr(fmt.Errorf("proxy identity failed: %w (%s)", err, cli.Clean(string(out), 200)))
		}
	}
	rawIdent, err := os.ReadFile(identPath)
	if err != nil {
		return exitErr(fmt.Errorf("read proxy identity: %w", err))
	}
	var ident struct {
		AID string `json:"aid"`
	}
	if err := json.Unmarshal(rawIdent, &ident); err != nil || strings.TrimSpace(ident.AID) == "" {
		return exitErr(errors.New("invalid proxy identity.json"))
	}
	if err := os.WriteFile(filepath.Join(pCfg, ".a4sx-overlay"), []byte(ident.AID+"\n"), 0o600); err != nil {
		return exitErr(fmt.Errorf("write overlay marker: %w", err))
	}
	if err := os.WriteFile(filepath.Join(pRt, ".a4sx-hrun"), []byte(ident.AID+"\n"), 0o600); err != nil {
		return exitErr(fmt.Errorf("write runtime marker: %w", err))
	}

	keyRoot := filepath.Dir(keyFile)
	relayOn := strings.TrimSpace(envLookup(baseEnv, "A4SX_LAUNCH_RELAY")) == "1"
	meshConf := map[string]any{
		"mesh_id":        cell.MeshID,
		"tier":           "reduced",
		"registry":       regOrigin,
		"key_file":       keyFile,
		"key_root":       keyRoot,
		"agent":          cell.Name,
		"cell":           cell.InstanceID,
		"allow_loopback": isLoopbackURL(regOrigin),
		"relay":          relayOn,
	}
	conf := map[string]any{
		"agent":           cell.Name,
		"island":          island,
		"proxy_id":        "launch-oc-" + cell.Name,
		"harness":         "mcp-attach",
		"harness_display": "opencode",
		"attach_dir":      attachDir,
		"attach_cell":     cell.InstanceID,
		"cells_json":      cli.CellsListPath(),
		"state_dir":       pState,
		"config_dir":      pCfg,
		"runtime_dir":     pRt,
		"mesh":            meshConf,
	}
	confBytes, err := json.MarshalIndent(conf, "", "  ")
	if err != nil {
		return exitErr(err)
	}
	confPath := filepath.Join(agentDir, "opencode-proxy-conf.json")
	if err := os.WriteFile(confPath, confBytes, 0o600); err != nil {
		return exitErr(err)
	}

	proxyEnv := setOrReplaceEnv(baseEnv, "XDG_RUNTIME_DIR", pSock)
	proxyEnv = setOrReplaceEnv(proxyEnv, "A4SX_OPENCODE_SERVER_URL", serverURL)
	proxyEnv = setOrReplaceEnv(proxyEnv, "A4SX_OPENCODE_SESSION_ID", sessionID)
	proxyEnv = setOrReplaceEnv(proxyEnv, "OPENCODE_SERVER_USERNAME", user)
	if pass != "" {
		proxyEnv = setOrReplaceEnv(proxyEnv, "OPENCODE_SERVER_PASSWORD", pass)
	}
	if strings.TrimSpace(envLookup(baseEnv, "A4SX_AUTO_WAKE_OPENCODE")) == "" {
		proxyEnv = setOrReplaceEnv(proxyEnv, "A4SX_AUTO_WAKE_OPENCODE", "1")
	}

	// the a4sx of an earlier launch that was killed hard still sends its last messages; until then the new one would end at once
	waitForHolder(filepath.Join(attachDir, "cells", cell.InstanceID+".run.lock"))
	proxyCmd := exec.Command(proxyBin, "run", "--config", confPath)
	proxyCmd.Env = proxyEnv
	proxyCmd.Stdout = s.Err
	proxyCmd.Stderr = s.Err
	proxyProc, err := startManagedProc(proxyCmd)
	if err != nil {
		return exitErr(fmt.Errorf("start a4sx-ipc-proxy: %w", err))
	}
	defer proxyProc.stop(grace)

	if err := waitAttachReady(sigCtx, attachDir, cell.InstanceID, openCodeAttachReadyTimeout, proxyProc.exited); err != nil {
		return exitErr(err)
	}
	started = true

	ocPID := 0
	if ocProc != nil && ocProc.cmd != nil && ocProc.cmd.Process != nil {
		ocPID = ocProc.cmd.Process.Pid
	}
	if s.Out != nil {
		fmt.Fprintf(s.Out, "opencode cell ready: cell=%s instance_id=%s mesh=%s server=%s session=%s attach_dir=%s opencode_pid=%d proxy_pid=%d\n",
			cell.Name, cell.InstanceID, cell.MeshID, serverURL, sessionID, attachDir, ocPID, proxyProc.cmd.Process.Pid)
	}

	select {
	case <-sigCtx.Done():
		return 0
	case <-deps.StopCh:
		return 0
	case err := <-proxyProc.exited:
		proxyProc.done = true
		if err != nil {
			return exitErr(fmt.Errorf("a4sx-ipc-proxy exited: %w", err))
		}
		return 0
	case err := <-ocExited:
		if ocProc != nil {
			ocProc.done = true
		}
		if err != nil {
			return exitErr(fmt.Errorf("opencode serve exited: %w", err))
		}
		return 0
	}
}
