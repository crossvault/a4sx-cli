package launch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

const fakeHelperSrc = `package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "mesh-capabilities" {
		switch os.Getenv("FAKE_PROBE_MODE") {
		case "grandchild":
			// Spawn a grandchild inheriting stdout that sleeps 30s, then exit immediately.
			c := exec.Command(os.Args[0], "__sleep_child")
			c.Stdout = os.Stdout
			if err := c.Start(); err == nil {
				if pf := os.Getenv("FAKE_GRANDCHILD_PID_FILE"); pf != "" {
					_ = os.WriteFile(pf, []byte(strconv.Itoa(c.Process.Pid)), 0o600)
				}
			}
			fmt.Println("{\"impl\":\"go\",\"mesh\":[\"a4sx-mesh/0.1\"],\"cell\":true}")
			return
		case "oversized":
			fmt.Print(strings.Repeat("x", 80*1024))
			fmt.Println("\n{\"impl\":\"go\",\"mesh\":[\"a4sx-mesh/0.1\"],\"cell\":true}")
			return
		}
		if raw := os.Getenv("FAKE_PROXY_CAPS"); raw != "" {
			fmt.Println(raw)
			return
		}
		fmt.Println("{\"impl\":\"go\",\"mesh\":[\"a4sx-mesh/0.1\"],\"cell\":true,\"lan_interface\":true,\"presence_notices\":true}")
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "identity" {
		switch os.Getenv("FAKE_IDENTITY_MODE") {
		case "hang":
			time.Sleep(30 * time.Second)
			return
		case "flood":
			_, _ = os.Stdout.WriteString(strings.Repeat("x", 2<<20))
			return
		case "grandchild":
			c := exec.Command(os.Args[0], "__sleep_child")
			c.Stdout = os.Stdout
			c.Stderr = os.Stderr
			if err := c.Start(); err == nil {
				if pf := os.Getenv("FAKE_GRANDCHILD_PID_FILE"); pf != "" {
					_ = os.WriteFile(pf, []byte(strconv.Itoa(c.Process.Pid)), 0o600)
				}
			}
			fmt.Println("{\"aid\":\"Iaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"short_id\":\"abcd1234\"}")
			return
		}
		if raw := os.Getenv("FAKE_IDENTITY_REPLY"); raw != "" {
			fmt.Println(raw)
			return
		}
		fmt.Println("{\"aid\":\"Iaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"short_id\":\"abcd1234\"}")
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "__sleep_child" {
		time.Sleep(30 * time.Second)
		return
	}
	if os.Getenv("FAKE_MODE") == "proxy" || (len(os.Args) > 1 && os.Args[1] == "run") {
		runProxy()
		return
	}
	runHarness()
}

func runProxy() {
	marker := os.Getenv("FAKE_PROXY_MARKER")
	keyLen := -1
	for i := 1; i+1 < len(os.Args); i++ {
		if os.Args[i] == "--mesh-key-fd" || os.Args[i] == "--mesh-key-handle" {
			if n, err := strconv.ParseUint(os.Args[i+1], 10, 64); err == nil {
				f := os.NewFile(uintptr(n), "mesh-key")
				if f != nil {
					b, _ := io.ReadAll(f)
					keyLen = len(strings.TrimSpace(string(b)))
					_ = f.Close()
				}
			}
		}
	}
	if marker != "" {
		_ = os.WriteFile(marker, []byte(fmt.Sprintf("keylen=%d", keyLen)), 0o600)
	}
	if early := os.Getenv("FAKE_EARLY_EXIT"); early != "" {
		code, _ := strconv.Atoi(early)
		fmt.Fprintln(os.Stderr, "proxy early exit test")
		os.Exit(code)
	}
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	select {
	case <-ch:
		if p := os.Getenv("FAKE_STOP_MARKER"); p != "" {
			_ = os.WriteFile(p, nil, 0o600)
		}
		os.Exit(0)
	case <-time.After(15 * time.Second):
		os.Exit(0)
	}
}

func runHarness() {
	if out := os.Getenv("FAKE_HARNESS_REPORT"); out != "" {
		rep := map[string]any{
			"argv":      os.Args,
			"base_url":  os.Getenv("ANTHROPIC_BASE_URL"),
			"has_token": os.Getenv("ANTHROPIC_AUTH_TOKEN") != "",
			"secure":    os.Getenv("CLAUDE_SECURESTORAGE_CONFIG_DIR"),
			"cfg_dir":   os.Getenv("CLAUDE_CONFIG_DIR"),
			"mesh":      os.Getenv("A4SX_MESH_SESSION"),
			"wd":        func() string { d, _ := os.Getwd(); return d }(),
		}
		if bu := os.Getenv("ANTHROPIC_BASE_URL"); bu != "" {
			if resp, err := http.Get(bu + "/_a4sx/health"); err == nil {
				rep["health"] = resp.StatusCode
				_ = resp.Body.Close()
			}
		}
		b, _ := json.Marshal(rep)
		_ = os.WriteFile(out, b, 0o600)
	}
	if sid := os.Getenv("FAKE_WRITE_SID"); sid != "" {
		ov := os.Getenv("CLAUDE_CONFIG_DIR")
		cwd := os.Getenv("FAKE_CWD")
		_ = os.MkdirAll(filepath.Join(ov, "sessions"), 0o700)
		rec, _ := json.Marshal(map[string]any{"sessionId": sid, "pid": os.Getpid(), "cwd": cwd})
		_ = os.WriteFile(filepath.Join(ov, "sessions", strconv.Itoa(os.Getpid())+".json"), rec, 0o600)
		// Write matching transcript.
		projDir := filepath.Join(ov, "projects", "p1")
		_ = os.MkdirAll(projDir, 0o700)
		_ = os.WriteFile(filepath.Join(projDir, sid+".jsonl"), []byte("{}\n"), 0o600)
	}
	if sf := os.Getenv("FAKE_STARTED_FILE"); sf != "" {
		_ = os.WriteFile(sf, []byte("started"), 0o600)
	}
	if ms := os.Getenv("FAKE_SLEEP_MS"); ms != "" {
		if d, err := strconv.Atoi(ms); err == nil && d > 0 {
			ch := make(chan os.Signal, 2)
			signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
			select {
			case <-ch:
				os.Exit(143)
			case <-time.After(time.Duration(d) * time.Millisecond):
			}
		}
	}
	code, _ := strconv.Atoi(os.Getenv("FAKE_EXIT"))
	os.Exit(code)
}
`

var (
	fakeHelperOnce sync.Once
	fakeHelperBin  string
	fakeHelperErr  error
)

func buildFakeHelper(t *testing.T) string {
	t.Helper()
	fakeHelperOnce.Do(func() {
		dir := filepath.Join(testiso.Root(), "fakehelper-bin")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			fakeHelperErr = err
			return
		}
		src := filepath.Join(dir, "main.go")
		if err := os.WriteFile(src, []byte(fakeHelperSrc), 0o600); err != nil {
			fakeHelperErr = err
			return
		}
		bin := filepath.Join(dir, "fakehelper")
		if runtime.GOOS == "windows" {
			bin += ".exe"
		}
		cmd := exec.Command("go", "build", "-o", bin, src)
		if out, err := cmd.CombinedOutput(); err != nil {
			fakeHelperErr = fmt.Errorf("go build fakehelper: %v\n%s", err, string(out))
			return
		}
		fakeHelperBin = bin
	})
	if fakeHelperErr != nil {
		t.Fatal(fakeHelperErr)
	}
	return fakeHelperBin
}

func TestSuperviseLifecycleKeyPassAndEarlyExit(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	bin := buildFakeHelper(t)
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "cell.key")
	const canaryKey = "a4sx_CANARY_KEY_FD_PASS_123456"
	if err := cli.WritePrivate(keyPath, []byte(canaryKey+"\n")); err != nil {
		t.Fatal(err)
	}

	// 1. Normal harness exit tears down proxy cleanly + proves key fd/handle inheritance.
	marker := filepath.Join(tmp, "proxy.marker")
	var outBuf, errBuf bytes.Buffer
	rc, err := Supervise(SuperviseConfig{
		HarnessArgv:    []string{bin},
		HarnessEnv:     append(os.Environ(), "FAKE_MODE=harness", "FAKE_SLEEP_MS=250", "FAKE_EXIT=0"),
		ProxyArgv:      []string{bin, "run"},
		ProxyEnv:       append(os.Environ(), "FAKE_MODE=proxy", "FAKE_PROXY_MARKER="+marker),
		ProxyLogPath:   filepath.Join(tmp, "proxy.stderr.log"),
		NoticesLogPath: filepath.Join(tmp, "launch-notices.log"),
		KeyFilePath:    keyPath,
		Streams:        cli.Streams{Out: &outBuf, Err: &errBuf},
		GraceTimeout:   1500 * time.Millisecond,
		Secrets:        []string{canaryKey},
	})
	if err != nil || rc != 0 {
		t.Fatalf("Supervise normal exit failed: rc=%d err=%v stderr=%s", rc, err, errBuf.String())
	}
	rawMarker, err := os.ReadFile(marker)
	if err != nil || !strings.Contains(string(rawMarker), "keylen=30") {
		t.Fatalf("expected proxy to read inherited key fd/handle (len 30), got %q err=%v", string(rawMarker), err)
	}

	// 2. Proxy early exit logs notice without corrupting harness exit code.
	errBuf.Reset()
	noticesPath := filepath.Join(tmp, "early-notices.log")
	rc, err = Supervise(SuperviseConfig{
		HarnessArgv:    []string{bin},
		HarnessEnv:     append(os.Environ(), "FAKE_MODE=harness", "FAKE_SLEEP_MS=300", "FAKE_EXIT=3"),
		ProxyArgv:      []string{bin, "run"},
		ProxyEnv:       append(os.Environ(), "FAKE_MODE=proxy", "FAKE_EARLY_EXIT=7"),
		ProxyLogPath:   filepath.Join(tmp, "early-proxy.stderr.log"),
		NoticesLogPath: noticesPath,
		Streams:        cli.Streams{Out: &outBuf, Err: &errBuf},
		GraceTimeout:   1 * time.Second,
	})
	if err != nil || rc != 3 {
		t.Fatalf("expected harness rc=3 preserved, got rc=%d err=%v", rc, err)
	}
	if !strings.Contains(errBuf.String(), "the ipc-proxy stopped (exit 7)") {
		t.Fatalf("expected proxy-stopped notice on stderr, got: %s", errBuf.String())
	}

	// 3. Programmatic StopCh terminates harness and cleans up proxy.
	startedFile := filepath.Join(tmp, "stopch-harness.started")
	stopCh := make(chan struct{})
	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(startedFile); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		close(stopCh)
	}()
	rc, err = Supervise(SuperviseConfig{
		HarnessArgv:  []string{bin},
		HarnessEnv:   append(os.Environ(), "FAKE_MODE=harness", "FAKE_SLEEP_MS=10000", "FAKE_STARTED_FILE="+startedFile),
		ProxyArgv:    []string{bin, "run"},
		ProxyEnv:     append(os.Environ(), "FAKE_MODE=proxy"),
		Streams:      cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}},
		GraceTimeout: 500 * time.Millisecond,
		StopCh:       stopCh,
	})
	<-stopDone
	if err != nil || rc == 0 {
		t.Fatalf("expected non-zero exit on StopCh, got rc=%d err=%v", rc, err)
	}
}

func TestRunWithDepsRouterAndSecretLeakAudit(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot(), UserClaudeDir())
	resetCellsStore(t)
	bin := buildFakeHelper(t)

	const (
		canaryCellKey   = "a4sx_CANARY_CELL_KEY_9876543210"
		canaryRouterTok = "rtok_CANARY_ROUTER_TOK_9876543210"
		canaryEnvSecret = "sk-CANARY_ENV_SECRET_9876543210"
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer upstream.Close()
	mintSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token_type": "router", "router_scope": "model",
			"token": canaryRouterTok, "base_url": upstream.URL, "base_urls": []string{upstream.URL}, "expires_in": 3600,
		})
	}))
	defer mintSrv.Close()

	mintBase := strings.TrimPrefix(mintSrv.URL, "http://")
	cell := writeStoredCellFixture(t, "msh_e2e1", "e2ecell", "ins_e2e0001", mintBase, canaryCellKey)
	cwd := t.TempDir()
	reportPath := filepath.Join(t.TempDir(), "harness-report.json")
	const wantSID = "fedcba98-7654-3210-fedc-ba9876543210"

	var outBuf, errBuf bytes.Buffer
	e2eArgs := []string{"--cell", "e2ecell", "--env", "SECRET_VAR=" + canaryEnvSecret}
	if runtime.GOOS == "darwin" {
		e2eArgs = append(e2eArgs, "--mesh-reduced-isolation")
	}
	rc := RunWithDeps(e2eArgs, cli.Streams{Out: &outBuf, Err: &errBuf}, Deps{
		ClaudeBin:    bin,
		ProxyBin:     bin,
		Cwd:          cwd,
		GraceTimeout: 1 * time.Second,
		Env: append(os.Environ(),
			"FAKE_MODE=harness",
			"FAKE_HARNESS_REPORT="+reportPath,
			"FAKE_WRITE_SID="+wantSID,
			"FAKE_CWD="+cwd,
			"FAKE_SLEEP_MS=200",
			"ANTHROPIC_API_KEY="+canaryRouterTok,
		),
	})
	if rc != 0 {
		t.Fatalf("RunWithDeps failed: rc=%d stderr=%s", rc, errBuf.String())
	}

	// Verify harness received localapi base URL and /_a4sx/health returned 200.
	repRaw, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("missing harness report: %v", err)
	}
	var rep map[string]any
	if err := json.Unmarshal(repRaw, &rep); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rep["base_url"].(string), "http://127.0.0.1:") || rep["has_token"] != true || rep["health"].(float64) != 200 {
		t.Fatalf("unexpected harness localapi report: %+v", rep)
	}

	// Verify post-exit resume line and saved last session.
	if !strings.Contains(errBuf.String(), "To resume this cell in the mesh:") || !strings.Contains(errBuf.String(), wantSID) {
		t.Fatalf("expected post-exit resume line with %s, got:\n%s", wantSID, errBuf.String())
	}
	if last := LoadLastSession(cell.Name, cell.InstanceID); last == nil || last.SessionID != wantSID {
		t.Fatalf("expected last session %s saved, got %+v", wantSID, last)
	}

	// Secret leak audit across all logs, diagnose snapshot, and terminal output!
	stateDir := AgentStateDir(cell.Name)
	overlay := filepath.Join(cli.StateHome(), cli.BrandSlug, "harness", cell.Name, "claude")
	checkPaths := []string{
		filepath.Join(stateDir, ReasoningProxyLogFile),
		filepath.Join(stateDir, ProxyStderrLogFile),
		filepath.Join(stateDir, LaunchNoticesLog),
		filepath.Join(overlay, DiagFile),
	}
	canaries := []string{canaryCellKey, canaryRouterTok, canaryEnvSecret}
	for _, p := range checkPaths {
		if b, rerr := os.ReadFile(p); rerr == nil {
			for _, c := range canaries {
				if strings.Contains(string(b), c) {
					t.Fatalf("SECRET LEAK: canary %q found in %s", c, p)
				}
			}
		}
	}
	for _, c := range canaries {
		if strings.Contains(outBuf.String(), c) || strings.Contains(errBuf.String(), c) {
			t.Fatalf("SECRET LEAK: canary %q found in stdout/stderr", c)
		}
	}
}

func TestRunWithDepsLocalLogin(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	resetCellsStore(t)
	bin := buildFakeHelper(t)

	writeStoredCellFixture(t, "msh_ll1", "llcell", "ins_ll0001", "127.0.0.1:19999", "a4sx_cellkey_ll_1234567890")
	reportPath := filepath.Join(t.TempDir(), "ll-report.json")
	var outBuf, errBuf bytes.Buffer
	llArgs := []string{"--cell", "llcell", "--local-login"}
	if runtime.GOOS == "darwin" {
		llArgs = append(llArgs, "--mesh-reduced-isolation")
	}
	rc := RunWithDeps(llArgs, cli.Streams{Out: &outBuf, Err: &errBuf}, Deps{
		ClaudeBin: bin,
		SkipProxy: true,
		Cwd:       t.TempDir(),
		Env:       append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+reportPath, "ANTHROPIC_API_KEY=should-be-scrubbed"),
	})
	if rc != 0 {
		t.Fatalf("RunWithDeps --local-login failed: rc=%d stderr=%s", rc, errBuf.String())
	}
	repRaw, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	var rep map[string]any
	_ = json.Unmarshal(repRaw, &rep)
	if rep["base_url"] != "" || rep["has_token"] != false || rep["secure"] != UserClaudeDir() {
		t.Fatalf("expected local-login env (no base_url/token, secure storage set), got: %+v", rep)
	}
}

func TestALaunchFromAnAttachedSessionPassesOnNoneOfItsCell(t *testing.T) {
	env := BuildChildEnv([]string{"PATH=/bin", "A4SX_CELL=mia", "A4SX_SESSION_ID=s1"}, "/ov", "/run", 0, "", "", true, nil)
	for _, kv := range env {
		if strings.HasPrefix(kv, "A4SX_CELL=") || strings.HasPrefix(kv, "A4SX_SESSION_ID=") {
			t.Errorf("passed on: %s", kv)
		}
	}
}

func TestALaunchSaysWhenThePluginStillRunsAnOlderA4sx(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	resetCellsStore(t)
	bin := buildFakeHelper(t)
	defer func(v string) { ccplugin.PluginVersion = v }(ccplugin.PluginVersion)
	ccplugin.PluginVersion = "1.0.3"
	exe, _ := os.Executable()
	exe, _ = filepath.EvalSymlinks(exe)
	exe = filepath.ToSlash(exe)
	writeStoredCellFixture(t, "msh_old1", "oldcell", "ins_old001", "127.0.0.1:9", "a4sx_cellkey_old_1234567890")
	dir := filepath.Join(cli.StateA4sx(), "claude-code-plugin")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Case   string
		Record json.RawMessage
		Warn   bool
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "cli_contract", "plugin_older.json")) // Python's too
	if err != nil || json.Unmarshal(raw, &cases) != nil || len(cases) == 0 {
		t.Fatalf("cases: %v", err)
	}
	start := func() *bytes.Buffer {
		var outBuf, errBuf bytes.Buffer
		if rc := RunWithDeps([]string{"--cell", "oldcell", "--local-login"}, cli.Streams{Out: &outBuf, Err: &errBuf}, Deps{
			ClaudeBin: bin, SkipProxy: true, Cwd: t.TempDir(), Env: append(os.Environ(), "FAKE_MODE=harness"),
		}); rc != 0 {
			t.Fatalf("rc=%d stderr=%s", rc, errBuf.String())
		}
		return &errBuf
	}
	for _, c := range cases {
		record := strings.ReplaceAll(string(c.Record), "{here}", exe)
		rec := filepath.Join(dir, "a4sx-install.json")
		if err := cli.WritePrivate(rec, []byte(record)); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(filepath.Join(dir, "a4sx-older-said.json"))
		errBuf := start()
		want := "a4sx: warning: " + strings.NewReplacer("{ver}", "0.59.189", "{path}", "/opt/old/amdx.py", "{cur}", "1.0.3",
			"{prog}", "a4sx").Replace(ccplugin.TextPluginOlder) + "\n"
		if strings.Contains(errBuf.String(), want) != c.Warn || strings.Contains(errBuf.String(), "older a4sx") != c.Warn {
			t.Errorf("%s: stderr = %q", c.Case, errBuf.String())
		}
		if raw, _ := os.ReadFile(rec); string(raw) != record {
			t.Errorf("the record was changed: %s", raw)
		}
	}
	// once per version: not at the next launch, again with another a4sx or another old one
	for _, c := range []struct {
		cur, old string
		warn     bool
	}{{"1.0.3", "0.59.189", true}, {"1.0.3", "0.59.189", false}, {"1.0.4", "0.59.189", true}, {"1.0.4", "0.59.189", false}, {"1.0.4", "1.0.3", true}} {
		ccplugin.PluginVersion = c.cur
		if err := cli.WritePrivate(filepath.Join(dir, "a4sx-install.json"), []byte(`{"version": "`+c.old+`", "registered": true, "cli": "/opt/old/amdx.py"}`)); err != nil {
			t.Fatal(err)
		}
		if errBuf := start(); strings.Contains(errBuf.String(), "older a4sx") != c.warn {
			t.Errorf("%+v: stderr = %q", c, errBuf.String())
		}
	}
}

func TestRunWithDepsMissingProxyFailsClosed(t *testing.T) {
	// Blocker #1 + S-1 + N-1: missing, non-executable, or non-Go/incapable a4sx-ipc-proxy
	// must fail closed with non-zero exit and MUST NOT spawn Claude Code.
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	resetCellsStore(t)
	bin := buildFakeHelper(t)

	writeStoredCellFixture(t, "msh_noprx1", "noprxcell", "ins_noprx01", "127.0.0.1:19999", "a4sx_cellkey_noprx_1234567890")
	reportPath := filepath.Join(t.TempDir(), "should-not-exist.json")
	emptyDir := t.TempDir()
	cleanEnv := []string{"PATH=" + emptyDir, "FAKE_MODE=harness", "FAKE_HARNESS_REPORT=" + reportPath}

	var outBuf, errBuf bytes.Buffer
	rc := RunWithDeps([]string{"--cell", "noprxcell", "--local-login"}, cli.Streams{Out: &outBuf, Err: &errBuf}, Deps{
		ClaudeBin: bin,
		ExePath:   filepath.Join(emptyDir, "a4sx"),
		Cwd:       t.TempDir(),
		Env:       cleanEnv,
	})
	if rc == 0 {
		t.Fatalf("expected non-zero exit when a4sx-ipc-proxy is missing; stdout=%q stderr=%q", outBuf.String(), errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "a4sx-ipc-proxy") {
		t.Fatalf("expected clear proxy-missing error on stderr, got: %q", errBuf.String())
	}
	if _, err := os.Stat(reportPath); err == nil {
		t.Fatalf("Claude Code harness was spawned despite missing a4sx-ipc-proxy! report=%s", reportPath)
	}

	// Explicit A4SX_IPC_PROXY_BIN in deps.Env (N-1) to a nonexistent file fails closed.
	errBuf.Reset()
	rc = RunWithDeps([]string{"--cell", "noprxcell", "--local-login"}, cli.Streams{Out: &outBuf, Err: &errBuf}, Deps{
		ClaudeBin: bin,
		ExePath:   filepath.Join(emptyDir, "a4sx"),
		Cwd:       t.TempDir(),
		Env:       append(append([]string(nil), cleanEnv...), "A4SX_IPC_PROXY_BIN="+filepath.Join(emptyDir, "does-not-exist")),
	})
	if rc == 0 {
		t.Fatalf("expected non-zero exit when A4SX_IPC_PROXY_BIN is missing")
	}
	if _, err := os.Stat(reportPath); err == nil {
		t.Fatalf("Claude Code harness was spawned despite missing A4SX_IPC_PROXY_BIN")
	}

	// S-1: Non-executable file on POSIX and stub binary that fails mesh-capabilities are refused.
	sibDir := t.TempDir()
	sibName := "a4sx-ipc-proxy"
	if cli.Win() {
		sibName += ".exe"
	}
	sibPath := filepath.Join(sibDir, sibName)
	if !cli.Win() {
		if err := os.WriteFile(sibPath, []byte("#!/bin/sh\necho '{\"impl\":\"go\",\"mesh\":[\"a4sx-mesh/0.1\"],\"cell\":true}'\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveProxyBin("", filepath.Join(sibDir, "a4sx"), cleanEnv, &Options{HasCell: true}, true, nil); err == nil {
			t.Fatalf("expected non-executable proxy file (0644) to be refused on POSIX")
		}
	}
	// Stub non-binary file (0755) fails real mesh-capabilities probe.
	if err := os.WriteFile(sibPath, []byte("not-a-valid-proxy-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !cli.Win() {
		if err := os.Chmod(sibPath, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := resolveProxyBin("", filepath.Join(sibDir, "a4sx"), cleanEnv, &Options{HasCell: true}, true, nil); err == nil {
		t.Fatalf("expected stub proxy binary failing mesh-capabilities to be refused")
	}

	// Sibling resolution succeeds when probe returns valid Go capabilities, and refuses missing caps.
	goodProbe := func(string) (cli.Obj, error) {
		v, err := cli.LoadsOrdered([]byte(`{"impl":"go","mesh":["a4sx-mesh/0.1"],"cell":true}`))
		if err != nil {
			return nil, err
		}
		return v.(cli.Obj), nil
	}
	got, err := resolveProxyBin("", filepath.Join(sibDir, "a4sx"), cleanEnv, &Options{HasCell: true}, true, goodProbe)
	if err != nil || got != sibPath {
		t.Fatalf("resolveProxyBin sibling: got=(%q, %v), want (%q, nil)", got, err, sibPath)
	}
	missingCellProbe := func(string) (cli.Obj, error) {
		v, _ := cli.LoadsOrdered([]byte(`{"impl":"go","mesh":["a4sx-mesh/0.1"],"cell":false}`))
		return v.(cli.Obj), nil
	}
	if _, err := resolveProxyBin("", filepath.Join(sibDir, "a4sx"), cleanEnv, &Options{HasCell: true}, true, missingCellProbe); err == nil {
		t.Fatalf("expected proxy lacking cell capability to be refused")
	}
}

func TestResolveClaudeUpFrontAndCmdShimGuard(t *testing.T) {
	// S-2: Missing claude must fail closed BEFORE minting and BEFORE writing any overlay.
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	resetCellsStore(t)
	var mintHits int
	mintSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mintHits++
		w.WriteHeader(500)
	}))
	defer mintSrv.Close()
	writeStoredCellFixture(t, "msh_nocl1", "noclaudecell", "ins_nocl01", strings.TrimPrefix(mintSrv.URL, "http://"), "a4sx_cellkey_nocl_1234567890")

	emptyDir := t.TempDir()
	var outBuf, errBuf bytes.Buffer
	rc := RunWithDeps([]string{"--cell", "noclaudecell"}, cli.Streams{Out: &outBuf, Err: &errBuf}, Deps{
		SkipProxy: true,
		Cwd:       t.TempDir(),
		Env:       []string{"PATH=" + emptyDir},
	})
	if rc == 0 {
		t.Fatalf("expected non-zero exit when claude is missing; stdout=%q stderr=%q", outBuf.String(), errBuf.String())
	}
	if mintHits != 0 {
		t.Fatalf("expected 0 mint requests when claude is missing, got %d", mintHits)
	}
	ovPath := filepath.Join(cli.StateHome(), cli.BrandSlug, "harness", "noclaudecell", "claude")
	if _, err := os.Stat(ovPath); err == nil {
		t.Fatalf("overlay dir %s was created despite missing claude", ovPath)
	}

	// S-2: Windows .cmd/.bat shim safety guard refuses all cmd.exe metacharacters.
	if !isBatchShim(`C:\Users\me\AppData\Roaming\npm\claude.cmd`) || !isBatchShim(`claude.BAT`) || isBatchShim(`claude.exe`) {
		t.Fatalf("unexpected isBatchShim classification")
	}
	if err := validateCmdShimArgv([]string{"--settings", `C:\Users\me\a4sx-settings.json`, "--model", "claude-sonnet-4-20250514"}); err != nil {
		t.Fatalf("expected clean argv accepted, got %v", err)
	}
	for _, bad := range []string{"x&calc.exe", "a|b", "a<b", "a>b", "a^b", "%TEMP%", "!VAR!", `a"b`, "a\rb", "a\nb"} {
		if err := validateCmdShimArgv([]string{"--model", bad}); err == nil {
			t.Fatalf("expected validateCmdShimArgv to refuse %q", bad)
		}
	}
	// Batch-shim path itself (hargv[0]) must also be refused if it contains cmd.exe metacharacters.
	for _, badPath := range []string{`C:\Users\a&b\claude.cmd`, `C:\Users\%TEMP%\claude.bat`} {
		if err := validateCmdShimArgv([]string{badPath, "--settings", `C:\Users\me\a4sx-settings.json`}); err == nil {
			t.Fatalf("expected validateCmdShimArgv to refuse unsafe shim path %q", badPath)
		}
	}

	// Verify claudeMissingErr includes platform install command on its own line (1:1 with Python).
	missErr := claudeMissingErr().Error()
	wantInstall := TextClaudeInstallUnix
	if cli.Win() {
		wantInstall = TextClaudeInstallWin
	}
	if !strings.Contains(missErr, "\n  "+wantInstall+"\n") {
		t.Fatalf("claudeMissingErr missing install command %q: %q", wantInstall, missErr)
	}

	// Verify harness.claude_path from user config is honoured, and invalid/relative values fail closed.
	bin := buildFakeHelper(t)
	cfgDir := t.TempDir()
	cfgFile := filepath.Join(cfgDir, "config.json")
	if err := os.WriteFile(cfgFile, []byte(`{"harness":{"claude_path":`+strconv.Quote(bin)+`}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := resolveClaudeBin("", cfgFile, []string{"PATH=" + emptyDir})
	if err != nil || got != bin {
		t.Fatalf("resolveClaudeBin(harness.claude_path): got=(%q, %v), want (%q, nil)", got, err, bin)
	}
	// Relative harness.claude_path must fail closed even if a valid claude exists on PATH.
	if err := os.WriteFile(cfgFile, []byte(`{"harness":{"claude_path":"relative/claude"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveClaudeBin("", cfgFile, []string{"PATH=" + filepath.Dir(bin)}); err == nil || !strings.Contains(err.Error(), "harness.claude_path") {
		t.Fatalf("expected relative harness.claude_path to fail closed, got err=%v", err)
	}
	// Nonexistent absolute harness.claude_path must fail closed.
	missingCfgBin := filepath.Join(cfgDir, "no-such-claude")
	if err := os.WriteFile(cfgFile, []byte(`{"harness":{"claude_path":`+strconv.Quote(missingCfgBin)+`}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveClaudeBin("", cfgFile, []string{"PATH=" + filepath.Dir(bin)}); err == nil || !strings.Contains(err.Error(), "harness.claude_path") {
		t.Fatalf("expected missing harness.claude_path to fail closed, got err=%v", err)
	}
	// Invalid JSON in config must fail closed (never fall back to PATH).
	if err := os.WriteFile(cfgFile, []byte(`{not valid json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveClaudeBin("", cfgFile, []string{"PATH=" + filepath.Dir(bin)}); err == nil || !strings.Contains(err.Error(), "not valid JSON") {
		t.Fatalf("expected invalid JSON config to fail closed, got err=%v", err)
	}
	// Non-string harness.claude_path (e.g. 42) must fail closed (never fall back to PATH).
	if err := os.WriteFile(cfgFile, []byte(`{"harness":{"claude_path":42}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveClaudeBin("", cfgFile, []string{"PATH=" + filepath.Dir(bin)}); err == nil || !strings.Contains(err.Error(), "harness.claude_path") {
		t.Fatalf("expected non-string harness.claude_path to fail closed, got err=%v", err)
	}
	// Missing explicit --config must fail closed (never fall back to PATH).
	missingExplicitCfg := filepath.Join(cfgDir, "does-not-exist.json")
	if _, err := resolveClaudeBin("", missingExplicitCfg, []string{"PATH=" + filepath.Dir(bin)}); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected missing explicit --config to fail closed, got err=%v", err)
	}
	// A4SX_CONFIG=~/c.json must expand ~ and honour harness.claude_path.
	fakeHome := t.TempDir()
	if cli.Win() {
		t.Setenv("USERPROFILE", fakeHome)
	} else {
		t.Setenv("HOME", fakeHome)
	}
	if err := os.WriteFile(filepath.Join(fakeHome, "c.json"), []byte(`{"harness":{"claude_path":`+strconv.Quote(bin)+`}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = resolveClaudeBin("", "", []string{"A4SX_CONFIG=~/c.json", "PATH=" + emptyDir})
	if err != nil || got != bin {
		t.Fatalf("resolveClaudeBin(A4SX_CONFIG=~/c.json): got=(%q, %v), want (%q, nil)", got, err, bin)
	}
}

func TestProbeProxyCapabilitiesBoundedAndWaitDelay(t *testing.T) {
	bin := buildFakeHelper(t)
	_, _ = probeProxyCapabilities(bin) // the first start of a program just built can take 10 s on Windows: not timed below

	// (a) Grandchild holding stdout open must fail closed via WaitDelay (~2s), not hang for 30s.
	t.Run("grandchild_wait_delay", func(t *testing.T) {
		pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
		t.Cleanup(func() {
			if raw, err := os.ReadFile(pidFile); err == nil {
				if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 0 {
					if p, err := os.FindProcess(pid); err == nil {
						_ = p.Kill()
						deadline := time.Now().Add(2 * time.Second)
						for time.Now().Before(deadline) && cli.Proc(pid) != nil {
							time.Sleep(10 * time.Millisecond)
						}
					}
				}
			}
		})
		t.Setenv("FAKE_PROBE_MODE", "grandchild")
		t.Setenv("FAKE_GRANDCHILD_PID_FILE", pidFile)
		start := time.Now()
		_, err := probeProxyCapabilities(bin)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatalf("expected probeProxyCapabilities to fail closed on grandchild holding stdout")
		}
		if elapsed > 10*time.Second {
			t.Fatalf("probeProxyCapabilities hung instead of firing WaitDelay: elapsed=%v", elapsed)
		}
	})

	// (b) Output exceeding 64 KiB must be capped and refused cleanly.
	t.Run("oversized_output_refused", func(t *testing.T) {
		t.Setenv("FAKE_PROBE_MODE", "oversized")
		if _, err := probeProxyCapabilities(bin); err == nil {
			t.Fatalf("expected probeProxyCapabilities to refuse >64 KiB output")
		}
	})
}

func TestTheSnapshotSaysThatTheProxyStopped(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	resetCellsStore(t)
	bin := buildFakeHelper(t)
	writeStoredCellFixture(t, "msh_px1", "pxcell", "ins_px0001", "127.0.0.1:9", "a4sx_cellkey_px_1234567890")
	for _, early := range []string{"", "0", "3"} { // "": the proxy runs until Claude Code ends
		sleepMS := "150"
		if early != "" {
			sleepMS = "400"
		}
		env := append(os.Environ(), "FAKE_MODE=harness", "FAKE_SLEEP_MS="+sleepMS)
		if early != "" {
			env = append(env, "FAKE_EARLY_EXIT="+early)
		}
		var out, errb bytes.Buffer
		rc := RunWithDeps([]string{"--cell", "pxcell", "--local-login"}, cli.Streams{Out: &out, Err: &errb}, Deps{
			ClaudeBin: bin, ProxyBin: bin, Cwd: t.TempDir(), GraceTimeout: time.Second, Env: env,
		})
		if rc != 0 {
			t.Fatalf("exit %q: rc=%d stderr=%s", early, rc, errb.String())
		}
		raw, err := os.ReadFile(filepath.Join(cli.StateHome(), cli.BrandSlug, "harness", "pxcell", "claude", DiagFile))
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		code, said := got["proxy_exit"]
		if said != (early != "") || said && fmt.Sprint(code) != early || got["cell"] != "pxcell" || got["proxy_pid"] == nil {
			t.Fatalf("exit %q: snapshot %s", early, raw)
		}
	}
}

func TestSuperviseCellProxyStartFailureFailsClosed(t *testing.T) {
	// For a --cell launch (RequireProxy=true), proxy start failure must STOP
	// without spawning Claude Code and emit the exact stamped stop string.
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	resetCellsStore(t)
	bin := buildFakeHelper(t)

	// 1) Supervise with RequireProxy=true and missing proxy binary -> stops before harness.Start().
	reportPath := filepath.Join(t.TempDir(), "must-not-spawn.json")
	missingProxy := filepath.Join(t.TempDir(), "no-such-proxy")
	var outBuf, errBuf bytes.Buffer
	rc, err := Supervise(SuperviseConfig{
		HarnessArgv:  []string{bin},
		HarnessEnv:   append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+reportPath),
		ProxyArgv:    []string{missingProxy, "run"},
		ProxyEnv:     os.Environ(),
		RequireProxy: true,
		Streams:      cli.Streams{Out: &outBuf, Err: &errBuf},
	})
	if rc == 0 || err == nil {
		t.Fatalf("expected non-zero error when required proxy fails to start; rc=%d err=%v", rc, err)
	}
	wantPrefix := "a4sx: the mesh proxy didn't start ("
	wantSuffix := "), so the cell can't send or receive messages. Nothing was started."
	if !strings.HasPrefix(err.Error(), wantPrefix) || !strings.HasSuffix(err.Error(), wantSuffix) {
		t.Fatalf("unexpected texts-M8-3 stop string: got %q, want prefix %q + suffix %q", err.Error(), wantPrefix, wantSuffix)
	}
	if _, serr := os.Stat(reportPath); serr == nil {
		t.Fatalf("Claude Code harness was spawned despite required proxy failure! report=%s", reportPath)
	}

	// 2) Full RunWithDeps --cell launch where proxy disappears before Supervise -> fails closed with exact stderr line.
	writeStoredCellFixture(t, "msh_m83", "m83cell", "ins_m8301", "127.0.0.1:19999", "a4sx_cellkey_m83_1234567890")
	proxyCopy := filepath.Join(t.TempDir(), filepath.Base(bin))
	rawBin, rerr := os.ReadFile(bin)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if werr := os.WriteFile(proxyCopy, rawBin, 0o755); werr != nil {
		t.Fatal(werr)
	}
	outBuf.Reset()
	errBuf.Reset()
	m83Args := []string{"--cell", "m83cell", "--local-login"}
	if runtime.GOOS == "darwin" {
		m83Args = append(m83Args, "--mesh-reduced-isolation")
	}
	rc = RunWithDeps(m83Args, cli.Streams{Out: &outBuf, Err: &errBuf}, Deps{
		ClaudeBin: bin,
		ProxyBin:  proxyCopy,
		ProxyProbe: func(p string) (cli.Obj, error) {
			_ = os.Remove(p) // simulate proxy failing to start right before Supervise
			v, _ := cli.LoadsOrdered([]byte(`{"impl":"go","mesh":["a4sx-mesh/0.1"],"cell":true}`))
			return v.(cli.Obj), nil
		},
		Cwd: t.TempDir(),
		Env: append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+reportPath),
	})
	if rc == 0 {
		t.Fatalf("expected non-zero exit when cell proxy fails to start")
	}
	stderrLine := strings.TrimSpace(errBuf.String())
	if !strings.HasPrefix(stderrLine, wantPrefix) || !strings.HasSuffix(stderrLine, wantSuffix) || strings.HasPrefix(stderrLine, "a4sx: a4sx:") {
		t.Fatalf("RunWithDeps stderr mismatch: got %q", stderrLine)
	}
	if _, serr := os.Stat(reportPath); serr == nil {
		t.Fatalf("Claude Code harness was spawned despite --cell proxy start failure! report=%s", reportPath)
	}

	// 3) Optional non-cell path (RequireProxy=false) runs harness and emits exact texts-M8-3 note string.
	optReport := filepath.Join(t.TempDir(), "opt-spawn.json")
	outBuf.Reset()
	errBuf.Reset()
	rc, err = Supervise(SuperviseConfig{
		HarnessArgv:  []string{bin},
		HarnessEnv:   append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+optReport),
		ProxyArgv:    []string{missingProxy, "run"},
		ProxyEnv:     os.Environ(),
		RequireProxy: false,
		Streams:      cli.Streams{Out: &outBuf, Err: &errBuf},
	})
	if rc != 0 || err != nil {
		t.Fatalf("expected optional-proxy Supervise to succeed: rc=%d err=%v stderr=%q", rc, err, errBuf.String())
	}
	noteLine := strings.TrimSpace(errBuf.String())
	wantNotePfx := "a4sx: note: the mesh proxy didn't start ("
	wantNoteSfx := "); this session runs without mesh messages."
	if !strings.HasPrefix(noteLine, wantNotePfx) || !strings.HasSuffix(noteLine, wantNoteSfx) || strings.HasPrefix(noteLine, "a4sx: a4sx:") {
		t.Fatalf("optional-proxy note mismatch: got %q", noteLine)
	}
	if _, serr := os.Stat(optReport); serr != nil {
		t.Fatalf("expected optional-proxy harness to run: %v", serr)
	}
}

func TestRunWithDepsWritesOutsideCwdConfig(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	resetCellsStore(t)
	bin := buildFakeHelper(t)

	writeStoredCellFixture(t, "msh_wc1", "wccell", "ins_wc0001", "127.0.0.1:19999", "a4sx_cellkey_wc_1234567890")

	runCase := func(t *testing.T, cfgPath string, autoAllow bool) (int, string, map[string]any, bool) {
		t.Helper()
		reportPath := filepath.Join(t.TempDir(), "report.json")
		args := []string{"--cell", "wccell", "--local-login"}
		if autoAllow {
			args = append(args, "--auto-allow-ipc-messages")
		}
		if cfgPath != "" {
			args = append(args, "--config", cfgPath)
		}
		if runtime.GOOS == "darwin" {
			args = append(args, "--mesh-reduced-isolation")
		}
		var outBuf, errBuf bytes.Buffer
		rc := RunWithDeps(args, cli.Streams{Out: &outBuf, Err: &errBuf}, Deps{
			ClaudeBin: bin,
			SkipProxy: true,
			Cwd:       t.TempDir(),
			Env:       append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+reportPath),
		})
		repRaw, rerr := os.ReadFile(reportPath)
		if rerr != nil {
			return rc, errBuf.String(), nil, false
		}
		var rep struct {
			Argv []string `json:"argv"`
		}
		if err := json.Unmarshal(repRaw, &rep); err != nil {
			t.Fatalf("unmarshal report: %v", err)
		}
		var spath string
		for i := 0; i+1 < len(rep.Argv); i++ {
			if rep.Argv[i] == "--settings" {
				spath = rep.Argv[i+1]
				break
			}
		}
		if spath == "" {
			t.Fatalf("missing --settings in harness argv: %v", rep.Argv)
		}
		raw, err := os.ReadFile(spath)
		if err != nil {
			t.Fatalf("read settings %s: %v", spath, err)
		}
		var settings map[string]any
		if err := json.Unmarshal(raw, &settings); err != nil {
			t.Fatalf("unmarshal settings: %v", err)
		}
		return rc, errBuf.String(), settings, true
	}

	hasWriteAsk := func(settings map[string]any) bool {
		hooks, _ := settings["hooks"].(map[string]any)
		pre, _ := hooks["PreToolUse"].([]any)
		for _, item := range pre {
			m, _ := item.(map[string]any)
			if m["matcher"] == IpcWriteTools {
				return true
			}
		}
		return false
	}

	for _, tc := range []struct {
		name      string
		cfgJSON   string
		autoAllow bool
		wantHook  bool
	}{
		{"missing_auto_allow", `{}`, true, false},
		{"explicit_true_auto_allow", `{"ipc":{"auto_allow_writes_outside_cwd":true}}`, true, false},
		{"explicit_false_auto_allow", `{"ipc":{"auto_allow_writes_outside_cwd":false}}`, true, true},
		{"explicit_false_no_auto_allow", `{"ipc":{"auto_allow_writes_outside_cwd":false}}`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgFile := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(cfgFile, []byte(tc.cfgJSON), 0o600); err != nil {
				t.Fatal(err)
			}
			rc, stderr, settings, spawned := runCase(t, cfgFile, tc.autoAllow)
			if rc != 0 || !spawned {
				t.Fatalf("rc=%d spawned=%v stderr=%s", rc, spawned, stderr)
			}
			if tc.autoAllow && settings["crossSessionInbound"] != "accept" {
				t.Fatalf("expected crossSessionInbound=accept, got %v", settings["crossSessionInbound"])
			}
			if got := hasWriteAsk(settings); got != tc.wantHook {
				t.Fatalf("hasWriteAsk=%v want %v (hooks=%v)", got, tc.wantHook, settings["hooks"])
			}
			if tc.wantHook {
				hooks := settings["hooks"].(map[string]any)
				cmd := hooks["PreToolUse"].([]any)[0].(map[string]any)["hooks"].([]any)[0].(map[string]any)["command"].(string)
				if !strings.Contains(cmd, "launch-hook write-ask") {
					t.Fatalf("unexpected write-ask hook command: %s", cmd)
				}
			}
		})
	}

	t.Run("user_config_default_path_explicit_false", func(t *testing.T) {
		ownCfg := cli.ConfigPath()
		if err := os.MkdirAll(filepath.Dir(ownCfg), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ownCfg, []byte(`{"ipc":{"auto_allow_writes_outside_cwd":false}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(ownCfg) })
		rc, stderr, settings, spawned := runCase(t, "", true)
		if rc != 0 || !spawned {
			t.Fatalf("rc=%d spawned=%v stderr=%s", rc, spawned, stderr)
		}
		if !hasWriteAsk(settings) {
			t.Fatalf("expected PreToolUse write-ask hook from user config.json, got hooks=%v", settings["hooks"])
		}
	})

	for _, bad := range []struct {
		name    string
		cfgJSON string
	}{
		{"nonbool_string", `{"ipc":{"auto_allow_writes_outside_cwd":"false"}}`},
		{"nonbool_number", `{"ipc":{"auto_allow_writes_outside_cwd":0}}`},
		{"nonbool_null", `{"ipc":{"auto_allow_writes_outside_cwd":null}}`},
	} {
		t.Run(bad.name, func(t *testing.T) {
			cfgFile := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(cfgFile, []byte(bad.cfgJSON), 0o600); err != nil {
				t.Fatal(err)
			}
			rc, stderr, _, spawned := runCase(t, cfgFile, true)
			if rc == 0 || spawned {
				t.Fatalf("expected non-zero exit and no harness spawn for %s, got rc=%d spawned=%v stderr=%s", bad.name, rc, spawned, stderr)
			}
			if !strings.Contains(stderr, "ipc.auto_allow_writes_outside_cwd: true or false") {
				t.Fatalf("unexpected error for %s: %q", bad.name, stderr)
			}
		})
	}
}
