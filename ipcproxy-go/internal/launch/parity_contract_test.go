package launch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/localapi"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func findPython3AndAmdx(t *testing.T) (string, string) {
	t.Helper()
	amdx, err := filepath.Abs(filepath.Join("..", "..", "..", "cli", "amdx.py"))
	if err != nil {
		t.Skipf("cannot resolve cli/amdx.py: %v", err)
	}
	if _, err := os.Stat(amdx); err != nil {
		t.Skipf("cli/amdx.py not present (%s): %v", amdx, err)
	}
	candidates := []string{"python3", "python"}
	if runtime.GOOS == "windows" {
		candidates = []string{"python", "python3"}
	}
	var paths []string
	for _, name := range candidates {
		if p, err := exec.LookPath(name); err == nil {
			paths = append(paths, p)
		}
	}
	// Scan every PATH entry so a leading WindowsApps Store stub (rc=9009) cannot shadow real Python.
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		for _, name := range candidates {
			exe := name
			if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(exe), ".exe") {
				exe += ".exe"
			}
			p := filepath.Join(dir, exe)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				paths = append(paths, p)
			}
		}
	}
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		key := p
		if runtime.GOOS == "windows" {
			key = strings.ToLower(filepath.Clean(p))
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out, err := exec.Command(p, "-I", "-c", "import sys; print(sys.version_info[0])").Output()
		if err == nil && strings.TrimSpace(string(out)) == "3" {
			return p, amdx
		}
	}
	t.Skip("python3 not available in PATH")
	return "", ""
}

func runPyAmdx(t *testing.T, pyBin, amdxPath, script string, stdin []byte, extraEnv ...string) string {
	t.Helper()
	loader := fmt.Sprintf(`import importlib.util, json, os, sys
spec = importlib.util.spec_from_file_location("amdx_parity", %q)
amdx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(amdx)
if os.name != "nt" and os.environ.get("XDG_RUNTIME_DIR"):
    amdx._ipc_runtime_base = lambda: os.environ["XDG_RUNTIME_DIR"]
`, amdxPath)
	cmd := exec.Command(pyBin, "-I", "-c", loader+script)
	cmd.Env = append(os.Environ(), append([]string{"PYTHONUTF8=1", "PYTHONIOENCODING=utf-8"}, extraEnv...)...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("python parity helper failed: %v\nstderr:\n%s\nstdout:\n%s", err, stderr.String(), stdout.String())
	}
	return stdout.String()
}

func setupParityEnv(t *testing.T) (overlay, cwd, cfgPath, senderDir string) {
	t.Helper()
	testiso.Check(t, cli.StateA4sx(), cli.CfgDir(), UserClaudeDir())
	root := t.TempDir()
	home := filepath.Join(root, "home")
	state := filepath.Join(root, "state")
	cfgDir := filepath.Join(root, "cfg")
	data := filepath.Join(root, "data")
	cache := filepath.Join(root, "cache")
	userClaude := filepath.Join(home, ".claude")
	overlay = filepath.Join(state, "a4sx", "harness", "paritycell", "claude")
	cwd = filepath.Join(root, "work")
	senderDir = filepath.Join(state, "a4sx", "agents", "paritycell", "state", "sender-notices")
	cfgPath = filepath.Join(cfgDir, "a4sx", "config.json")
	for _, d := range []string{home, state, cfgDir, data, cache, userClaude, overlay, cwd, senderDir, filepath.Dir(cfgPath)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	t.Setenv("XDG_DATA_HOME", data)
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("CLAUDE_CONFIG_DIR", userClaude)
	t.Setenv("CLAUDE_SECURESTORAGE_CONFIG_DIR", userClaude)
	if cli.Win() {
		localApp := filepath.Join(root, "localappdata")
		roamingApp := filepath.Join(root, "appdata")
		for _, d := range []string{localApp, roamingApp} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("LOCALAPPDATA", localApp)
		t.Setenv("APPDATA", roamingApp)
	}
	return overlay, cwd, cfgPath, senderDir
}

// TestParitySettingsJSON compares Go RenderSettings against Python amdx._ipc_settings byte-for-byte
// on env, permissions.deny, crossSessionInbound, and sandbox across 4 launch modes.
func TestParitySettingsJSON(t *testing.T) {
	pyBin, amdxPath := findPython3AndAmdx(t)
	overlay, cwd, cfgPath, senderDir := setupParityEnv(t)

	cases := []struct {
		name      string
		port      int
		secret    string
		sandbox   bool
		mesh      bool
		autoAllow bool
		headless  bool
		binExists bool
		cfg       map[string]any
		pyCfg     string
	}{
		{name: "mesh_router", port: 41234, secret: "parity-secret-abc123", sandbox: !cli.Win(), mesh: true, pyCfg: "{}"},
		{name: "mesh_router_bin_present", port: 41234, secret: "parity-secret-abc123", sandbox: !cli.Win(), mesh: true, binExists: true, pyCfg: "{}"},
		{name: "mesh_local_login", port: 0, secret: "", sandbox: false, mesh: true, pyCfg: "{}"},
		{name: "mesh_auto_allow", port: 41235, secret: "parity-secret-def456", sandbox: !cli.Win(), mesh: true, autoAllow: true, pyCfg: "{}"},
		{name: "mesh_auto_allow_writes_true", port: 41235, secret: "parity-secret-def456", sandbox: !cli.Win(), mesh: true, autoAllow: true,
			cfg: map[string]any{"ipc": map[string]any{IpcWritesKey: true}}, pyCfg: `{"ipc": {"auto_allow_writes_outside_cwd": True}}`},
		{name: "mesh_auto_allow_writes_false", port: 41235, secret: "parity-secret-def456", sandbox: !cli.Win(), mesh: true, autoAllow: true,
			cfg: map[string]any{"ipc": map[string]any{IpcWritesKey: false}}, pyCfg: `{"ipc": {"auto_allow_writes_outside_cwd": False}}`},
		{name: "mesh_no_auto_allow_writes_false", port: 41235, secret: "parity-secret-def456", sandbox: !cli.Win(), mesh: true, autoAllow: false,
			cfg: map[string]any{"ipc": map[string]any{IpcWritesKey: false}}, pyCfg: `{"ipc": {"auto_allow_writes_outside_cwd": False}}`},
		{name: "mesh_headless_hold", port: 41236, secret: "parity-secret-ghi789", sandbox: false, mesh: true, headless: true, pyCfg: "{}"},
		{name: "plain_no_mesh", port: 41237, secret: "parity-secret-jkl012", sandbox: !cli.Win(), mesh: false, binExists: true, pyCfg: "{}"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			binDir := filepath.Join(cli.StateA4sx(), "bin")
			if tc.binExists {
				if err := os.MkdirAll(binDir, 0o700); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.RemoveAll(binDir) })
			} else {
				_ = os.RemoveAll(binDir)
			}
			goObj, err := RenderSettings(SettingsOptions{
				Overlay:             overlay,
				Name:                "paritycell",
				Island:              "default",
				Port:                tc.port,
				Secret:              tc.secret,
				ConfigPath:          cfgPath,
				Cwd:                 cwd,
				Sandbox:             tc.sandbox,
				Mesh:                tc.mesh,
				Cfg:                 tc.cfg,
				AutoAllowMessages:   tc.autoAllow,
				Headless:            tc.headless,
				SenderDir:           senderDir,
				SkipGoInstallDenies: true,
			})
			if err != nil {
				t.Fatalf("RenderSettings: %v", err)
			}
			// Strip hooks for strict byte-for-byte diff (hooks are intentionally Python-free Go subcommands,
			// compared structurally below and behaviorally in TestParityHooks).
			stripHooks := func(raw []byte) string {
				v, err := cli.LoadsOrdered(raw)
				if err != nil {
					t.Fatalf("LoadsOrdered: %v\nraw=%s", err, raw)
				}
				obj, ok := v.(pyjson.Obj)
				if !ok {
					t.Fatalf("expected object, got %T", v)
				}
				var kept pyjson.Obj
				for _, kv := range obj {
					if kv.K != "hooks" {
						kept = append(kept, kv)
					}
				}
				return cli.DumpsPy(kept, 2)
			}

			pyPort := "None"
			pySecret := "None"
			if tc.port > 0 {
				pyPort = fmt.Sprintf("%d", tc.port)
				pySecret = fmt.Sprintf("%q", tc.secret)
			}
			pyBool := func(b bool) string {
				if b {
					return "True"
				}
				return "False"
			}
			pyMesh := "None"
			if tc.mesh {
				pyMesh = `{"mesh_id": "msh_parity1"}`
			}
			script := fmt.Sprintf(`
if hasattr(amdx, "_go_install_protected_paths"):
    amdx._go_install_protected_paths = lambda: ([], [])
p = amdx._ipc_settings(%q, "paritycell", "default", %s, %s, %s,
    config_path=%q, cwd=%q, mesh=%s, cfg=%s,
    auto_allow_messages=%s, host_held=False, headless=%s, sender_dir=%q)
with open(p, "r", encoding="utf-8") as f:
    sys.stdout.write(f.read())
`, overlay, pyPort, pySecret, pyBool(tc.sandbox), cfgPath, cwd, pyMesh, tc.pyCfg, pyBool(tc.autoAllow), pyBool(tc.headless), senderDir)
			pyRaw := runPyAmdx(t, pyBin, amdxPath, script, nil)

			goStripped := stripHooks([]byte(FormatSettingsJSON(goObj)))
			pyStripped := stripHooks([]byte(pyRaw))
			if goStripped != pyStripped {
				t.Fatalf("a4sx-settings.json mismatch (excluding deliberate Python-free hooks):\n--- GO ---\n%s\n--- PYTHON ---\n%s", goStripped, pyStripped)
			}

			// Also verify default Go settings (SkipGoInstallDenies=false) are a strict superset of
			// Python's full settings including #3387 Go install denies.
			fullScript := fmt.Sprintf(`
p = amdx._ipc_settings(%q, "paritycell", "default", %s, %s, %s,
    config_path=%q, cwd=%q, mesh=%s, cfg=%s,
    auto_allow_messages=%s, host_held=False, headless=%s, sender_dir=%q)
with open(p, "r", encoding="utf-8") as f:
    sys.stdout.write(f.read())
`, overlay, pyPort, pySecret, pyBool(tc.sandbox), cfgPath, cwd, pyMesh, tc.pyCfg, pyBool(tc.autoAllow), pyBool(tc.headless), senderDir)
			pyFullRaw := runPyAmdx(t, pyBin, amdxPath, fullScript, nil)
			goFullObj, err := RenderSettings(SettingsOptions{
				Overlay:             overlay,
				Name:                "paritycell",
				Island:              "default",
				Port:                tc.port,
				Secret:              tc.secret,
				ConfigPath:          cfgPath,
				Cwd:                 cwd,
				Sandbox:             tc.sandbox,
				Mesh:                tc.mesh,
				Cfg:                 tc.cfg,
				AutoAllowMessages:   tc.autoAllow,
				Headless:            tc.headless,
				SenderDir:           senderDir,
				SkipGoInstallDenies: false,
			})
			if err != nil {
				t.Fatalf("RenderSettings (full): %v", err)
			}
			var pyDoc, goDoc struct {
				Permissions struct {
					Deny []string `json:"deny"`
				} `json:"permissions"`
				Sandbox struct {
					Filesystem struct {
						DenyWrite []string `json:"denyWrite"`
						DenyRead  []string `json:"denyRead"`
					} `json:"filesystem"`
				} `json:"sandbox"`
			}
			if err := json.Unmarshal([]byte(pyFullRaw), &pyDoc); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(FormatSettingsJSON(goFullObj)), &goDoc); err != nil {
				t.Fatal(err)
			}
			assertSuperset := func(label string, pyList, goList []string) {
				have := make(map[string]bool, len(goList))
				for _, x := range goList {
					have[x] = true
				}
				for _, x := range pyList {
					if !have[x] {
						t.Errorf("%s: Go default settings missing Python %s entry %q", tc.name, label, x)
					}
				}
			}
			assertSuperset("permissions.deny", pyDoc.Permissions.Deny, goDoc.Permissions.Deny)
			assertSuperset("sandbox.filesystem.denyWrite", pyDoc.Sandbox.Filesystem.DenyWrite, goDoc.Sandbox.Filesystem.DenyWrite)
			assertSuperset("sandbox.filesystem.denyRead", pyDoc.Sandbox.Filesystem.DenyRead, goDoc.Sandbox.Filesystem.DenyRead)
			assertSuperset("sandbox.filesystem.denyRead (py vs go)", goDoc.Sandbox.Filesystem.DenyRead, pyDoc.Sandbox.Filesystem.DenyRead)
			// Part A parity: exact same Read(...) rules and zero Bash(...) rules on both sides.
			filterPrefix := func(xs []string, pfx string) (out []string) {
				for _, x := range xs {
					if strings.HasPrefix(x, pfx) {
						out = append(out, x)
					}
				}
				return out
			}
			if pyBash, goBash := filterPrefix(pyDoc.Permissions.Deny, "Bash("), filterPrefix(goDoc.Permissions.Deny, "Bash("); len(pyBash) != 0 || len(goBash) != 0 {
				t.Errorf("%s: unexpected Bash deny rules: py=%v go=%v", tc.name, pyBash, goBash)
			}
			if pyRead, goRead := filterPrefix(pyDoc.Permissions.Deny, "Read("), filterPrefix(goDoc.Permissions.Deny, "Read("); !slices.Equal(pyRead, goRead) {
				t.Errorf("%s: Read deny mismatch:\npy=%v\ngo=%v", tc.name, pyRead, goRead)
			}

			// Verify hook event keys and matchers match Python structurally.
			var goMap, pyMap map[string]any
			_ = json.Unmarshal([]byte(FormatSettingsJSON(goObj)), &goMap)
			_ = json.Unmarshal([]byte(pyRaw), &pyMap)
			goHooks, _ := goMap["hooks"].(map[string]any)
			pyHooks, _ := pyMap["hooks"].(map[string]any)
			if len(goHooks) != len(pyHooks) {
				t.Fatalf("hooks event count mismatch: go=%v py=%v", goHooks, pyHooks)
			}
			for ev := range pyHooks {
				if _, ok := goHooks[ev]; !ok {
					t.Fatalf("missing hook event %q in Go settings", ev)
				}
			}
		})
	}
}

// TestParityCellPrompt compares Go PrepareCellPromptArgs against Python amdx._cell_launch_line_args
// byte-for-byte on a4sx-cell-prompt.md and returned (promptArgs, rest).
func TestParityCellPrompt(t *testing.T) {
	pyBin, amdxPath := findPython3AndAmdx(t)
	overlay, _, _, _ := setupParityEnv(t)

	userPrompt := filepath.Join(t.TempDir(), "user-prompt.md")
	if err := os.WriteFile(userPrompt, []byte("Extra user instruction line.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missingPrompt := filepath.Join(t.TempDir(), "does-not-exist.md")

	cases := []struct {
		name string
		rest []string
	}{
		{name: "plain", rest: []string{"--resume", "abc12345"}},
		{name: "merge_user_file", rest: []string{"--append-system-prompt-file", userPrompt, "--verbose"}},
		{name: "unreadable_fallback", rest: []string{"--append-system-prompt-file", missingPrompt, "--verbose"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			goOv := filepath.Join(overlay, "go-"+tc.name)
			pyOv := filepath.Join(overlay, "py-"+tc.name)
			for _, d := range []string{goOv, pyOv} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			goFlags, goRest, err := PrepareCellPromptArgs(goOv, CellPromptInput{
				IsMesh: true, CellName: "paritycell", AgentName: "paritycell", MeshName: "testmesh", MeshID: "msh_parity1",
			}, tc.rest)
			if err != nil {
				t.Fatalf("PrepareCellPromptArgs: %v", err)
			}
			goContent, err := os.ReadFile(filepath.Join(goOv, LaunchLineFile))
			if err != nil {
				t.Fatalf("read Go prompt file: %v", err)
			}

			restJSON, _ := json.Marshal(tc.rest)
			script := fmt.Sprintf(`
pre = {"name": "paritycell", "mesh": {"mesh_id": "msh_parity1", "mesh_name": "testmesh", "cell": {"name": "paritycell", "mesh_id": "msh_parity1", "mesh_name": "testmesh"}}}
flags, keep = amdx._cell_launch_line_args(%q, pre, json.loads(%q))
with open(os.path.join(%q, amdx.IPC_LAUNCH_LINE_FILE), "r", encoding="utf-8") as f:
    content = f.read()
sys.stdout.write(json.dumps({"flags": flags, "keep": keep, "content": content}))
`, pyOv, string(restJSON), pyOv)
			pyOut := runPyAmdx(t, pyBin, amdxPath, script, nil)
			var pyRes struct {
				Flags   []string `json:"flags"`
				Keep    []string `json:"keep"`
				Content string   `json:"content"`
			}
			if err := json.Unmarshal([]byte(pyOut), &pyRes); err != nil {
				t.Fatal(err)
			}
			if string(goContent) != pyRes.Content {
				t.Fatalf("a4sx-cell-prompt.md byte mismatch:\nGO: %q\nPY: %q", string(goContent), pyRes.Content)
			}
			if len(goFlags) != len(pyRes.Flags) || goFlags[0] != pyRes.Flags[0] || filepath.Base(goFlags[1]) != filepath.Base(pyRes.Flags[1]) {
				t.Fatalf("prompt flags mismatch: go=%v py=%v", goFlags, pyRes.Flags)
			}
			if !slices.Equal(goRest, pyRes.Keep) {
				t.Fatalf("remaining rest args mismatch: go=%v py=%v", goRest, pyRes.Keep)
			}
		})
	}
}

// TestParityChildEnv compares localapi.ChildEnv against Python amdx._rproxy_child_env.
func TestParityChildEnv(t *testing.T) {
	pyBin, amdxPath := findPython3AndAmdx(t)

	inEnv := map[string]string{
		"PATH":                     "/usr/bin:/bin",
		"KEEP_ME":                  "hello",
		"ANTHROPIC_API_KEY":        "sk-ant-should-drop",
		"ANTHROPIC_AUTH_TOKEN":     "old-token",
		"ANTHROPIC_CUSTOM_HEADERS": "X-Custom: 1",
		"EMIT_TOKEN_FILE":          "/tmp/emit.tok",
		"POLARIS_OLD":              "1",
		"AMDX_OLD":                 "2",
		"AGENT_MDX_OLD":            "3",
		"LEAK_CARRIER":             "prefix-UPSTREAM_SECRET_CANARY-suffix",
		"NO_PROXY":                 "internal.local",
	}
	if !cli.Win() {
		inEnv["no_proxy"] = "10.0.0.1,localhost"
	}
	goChild := localapi.ChildEnv(inEnv, 43210, "launch-secret-xyz", "UPSTREAM_SECRET_CANARY")

	inJSON, _ := json.Marshal(inEnv)
	script := fmt.Sprintf(`
out = amdx._rproxy_child_env(json.loads(%q), 43210, "launch-secret-xyz", "UPSTREAM_SECRET_CANARY")
sys.stdout.write(json.dumps(out))
`, string(inJSON))
	pyOut := runPyAmdx(t, pyBin, amdxPath, script, nil)
	var pyChild map[string]string
	if err := json.Unmarshal([]byte(pyOut), &pyChild); err != nil {
		t.Fatal(err)
	}
	if cli.Win() {
		// On Windows, localapi intentionally folds NO_PROXY/no_proxy into a single NO_PROXY key (M8-1 S2)
		// because Windows CreateProcess rejects duplicate case-insensitive env vars; Python's dict emits both.
		delete(pyChild, "no_proxy")
	}
	if !reflect.DeepEqual(goChild, pyChild) {
		t.Fatalf("child env mismatch:\nGO: %+v\nPY: %+v", goChild, pyChild)
	}
}

// TestParityWinMessagingArgs compares Go WinMessagingArgs against Python amdx._ipc_win_messaging_args.
func TestParityWinMessagingArgs(t *testing.T) {
	pyBin, amdxPath := findPython3AndAmdx(t)
	pipeRE := regexp.MustCompile(`^\\\\\.\\pipe\\LOCAL\\cc-msg-[0-9a-f]{32}$`)

	for _, tc := range []struct {
		name string
		argv []string
	}{
		{name: "inject_default", argv: []string{"claude", "--resume", "abc"}},
		{name: "already_present", argv: []string{"claude", "--messaging-socket-path", `\\.\pipe\LOCAL\custom`}},
		{name: "already_present_eq", argv: []string{"claude", `--messaging-socket-path=\\.\pipe\LOCAL\custom`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			goArgs := WinMessagingArgs(tc.argv, nil)
			argvJSON, _ := json.Marshal(tc.argv)
			script := fmt.Sprintf(`sys.stdout.write(json.dumps(amdx._ipc_win_messaging_args(json.loads(%q))))`, string(argvJSON))
			pyOut := runPyAmdx(t, pyBin, amdxPath, script, nil)
			var pyArgs []string
			if err := json.Unmarshal([]byte(pyOut), &pyArgs); err != nil {
				t.Fatal(err)
			}
			if len(goArgs) != len(pyArgs) {
				t.Fatalf("WinMessagingArgs length mismatch: go=%v py=%v", goArgs, pyArgs)
			}
			if len(goArgs) == 2 {
				if goArgs[0] != pyArgs[0] || !pipeRE.MatchString(goArgs[1]) || !pipeRE.MatchString(pyArgs[1]) {
					t.Fatalf("WinMessagingArgs format mismatch: go=%v py=%v", goArgs, pyArgs)
				}
			}
		})
	}
}

// TestParityLocalAPI runs Go localapi.Start and Python amdx.start_reasoning_proxy side-by-side
// against the same mock upstream and asserts identical HTTP status codes & behaviors.
func TestParityLocalAPI(t *testing.T) {
	pyBin, amdxPath := findPython3AndAmdx(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(string(raw), `"fail502":true`) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(502)
			_, _ = w.Write([]byte(`{"error":{"message":"backend down"}}`))
			return
		}
		if r.Header.Get("X-Fleet-Token") != "rtok_parity_upstream_123456" {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"id":"msg_parity_ok"}`))
	}))
	defer upstream.Close()

	const failHint = "Try restarting the cell."
	goProxy, err := localapi.Start(localapi.Config{
		Upstream:    upstream.URL,
		UpstreamKey: "rtok_parity_upstream_123456",
		Kind:        "fleet",
		FleetToken:  true,
		FleetHosts:  []string{localapi.OriginOf(upstream.URL)},
		FailHint:    failHint,
	})
	if err != nil {
		t.Fatalf("localapi.Start: %v", err)
	}
	defer func() { _ = goProxy.Close() }()

	// Launch Python start_reasoning_proxy in a background subprocess and read its port/secret line.
	pyScript := fmt.Sprintf(`import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("amdx_parity", %q)
amdx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(amdx)
srv, port, secret = amdx.start_reasoning_proxy(
    %q, "rtok_parity_upstream_123456", [],
    fleet_token=True, kind="fleet", fleet_hosts=[%q], fail_hint=%q)
sys.stdout.write(json.dumps({"port": port, "secret": secret}) + "\n")
sys.stdout.flush()
sys.stdin.read()
srv.shutdown()
`, amdxPath, upstream.URL, localapi.OriginOf(upstream.URL), failHint)

	pyCmd := exec.Command(pyBin, "-I", "-c", pyScript)
	pyCmd.Env = append(os.Environ(), "PYTHONUTF8=1")
	pyIn, err := pyCmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	pyOutPipe, err := pyCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var pyErr bytes.Buffer
	pyCmd.Stderr = &pyErr
	if err := pyCmd.Start(); err != nil {
		t.Fatalf("start python proxy: %v", err)
	}
	defer func() {
		_ = pyIn.Close()
		_ = pyCmd.Process.Kill()
		_ = pyCmd.Wait()
	}()

	var pyInfo struct {
		Port   int    `json:"port"`
		Secret string `json:"secret"`
	}
	dec := json.NewDecoder(pyOutPipe)
	if err := dec.Decode(&pyInfo); err != nil {
		t.Fatalf("read python proxy ready line: %v (stderr=%s)", err, pyErr.String())
	}

	probe := func(port int, secret, method, path, host, origin, auth, reqBody string) (int, string) {
		u := fmt.Sprintf("http://127.0.0.1:%d%s", port, path)
		var body io.Reader
		if method == http.MethodPost {
			if reqBody == "" {
				reqBody = `{"model":"claude"}`
			}
			body = strings.NewReader(reqBody)
		}
		req, err := http.NewRequest(method, u, body)
		if err != nil {
			t.Fatal(err)
		}
		if host != "" {
			req.Host = host
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if auth == "__VALID__" {
			req.Header.Set("X-Api-Key", secret)
		} else if auth != "" {
			req.Header.Set("X-Api-Key", auth)
		}
		c := &http.Client{Timeout: 5 * time.Second}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("probe %s %s (port %d): %v", method, path, port, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(raw)
	}

	cases := []struct {
		name      string
		method    string
		path      string
		host      string
		origin    string
		auth      string
		reqBody   string
		wantCode  int
		pyPre3387 int // optional pre-#3387 Python status when stricter Go guard rejects
		wantSub   string
	}{
		{name: "health", method: "GET", path: "/_a4sx/health", wantCode: 200, wantSub: `"ok":true`},
		{name: "hello_head", method: "HEAD", path: "/api/hello", wantCode: 200},
		{name: "wrong_host", method: "POST", path: "/v1/messages", host: "evil.example:9999", auth: "__VALID__", wantCode: 421},
		{name: "origin_forbidden", method: "POST", path: "/v1/messages", origin: "https://evil.example", auth: "__VALID__", wantCode: 403, pyPre3387: 200},
		{name: "unauthorized", method: "POST", path: "/v1/messages", auth: "wrong-secret", wantCode: 401},
		{name: "not_forwarded", method: "GET", path: "/v1/models", auth: "__VALID__", wantCode: 404},
		{name: "messages_ok", method: "POST", path: "/v1/messages", auth: "__VALID__", wantCode: 200, wantSub: "msg_parity_ok"},
		{name: "fail_hint_502", method: "POST", path: "/v1/messages", auth: "__VALID__", reqBody: `{"fail502":true}`, wantCode: 502, wantSub: failHint},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			goCode, goBody := probe(goProxy.Port(), goProxy.Secret(), tc.method, tc.path, tc.host, tc.origin, tc.auth, tc.reqBody)
			pyCode, pyBody := probe(pyInfo.Port, pyInfo.Secret, tc.method, tc.path, tc.host, tc.origin, tc.auth, tc.reqBody)
			pyOK := pyCode == tc.wantCode || (tc.pyPre3387 != 0 && pyCode == tc.pyPre3387)
			if goCode != tc.wantCode || !pyOK {
				t.Fatalf("status mismatch: want=%d go=%d (%q) py=%d (%q)", tc.wantCode, goCode, goBody, pyCode, pyBody)
			}
			if tc.wantSub != "" {
				// Normalize whitespace for JSON comparison ({"ok": true} vs {"ok":true}).
				goNorm := strings.ReplaceAll(goBody, ": ", ":")
				pyNorm := strings.ReplaceAll(pyBody, ": ", ":")
				if !strings.Contains(goNorm, tc.wantSub) || !strings.Contains(pyNorm, tc.wantSub) {
					t.Fatalf("body missing %q: go=%q py=%q", tc.wantSub, goBody, pyBody)
				}
			}
		})
	}
}

// TestParityHooks runs Go LaunchHook against Python's inline hook scripts from _ipc_write_ask_hook,
// _ipc_sender_hook, and _ipc_info_hook on identical inputs and verifies identical JSON decisions.
func TestParityHooks(t *testing.T) {
	pyBin, amdxPath := findPython3AndAmdx(t)
	_, cwd, _, _ := setupParityEnv(t)

	insideFile := filepath.Join(cwd, "sub.txt")
	outsideFile := filepath.Join(t.TempDir(), "outside.txt")
	reason := "a4sx: needs user OK"

	t.Run("write_ask", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			payload string
		}{
			{name: "inside", payload: fmt.Sprintf(`{"tool_input":{"file_path":%q},"cwd":%q}`, insideFile, cwd)},
			{name: "outside", payload: fmt.Sprintf(`{"tool_input":{"file_path":%q},"cwd":%q}`, outsideFile, cwd)},
			{name: "malformed_fail_closed", payload: `{not json`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				goOut, goRC := LaunchHook(HookWriteAsk, []string{evalSymlinksBestEffort(cwd), reason, evalSymlinksBestEffort(cli.Home())}, strings.NewReader(tc.payload), nil)
				if goRC != 0 {
					t.Fatalf("Go write-ask rc=%d", goRC)
				}
				script := fmt.Sprintf(`
import subprocess
code = amdx._IPC_WRITE_HOOK_PY
res = subprocess.run([sys.executable, "-I", "-c", code, %q, %q, %q], input=%q.encode("utf-8"), capture_output=True)
sys.stdout.write(res.stdout.decode("utf-8"))
`, evalSymlinksBestEffort(cwd), reason, evalSymlinksBestEffort(cli.Home()), tc.payload)
				pyOut := runPyAmdx(t, pyBin, amdxPath, script, nil)
				if strings.TrimSpace(goOut) != strings.TrimSpace(pyOut) {
					t.Fatalf("write-ask output mismatch:\nGO: %q\nPY: %q", goOut, pyOut)
				}
			})
		}
	})

	t.Run("sender_notice", func(t *testing.T) {
		msgID := "paritymsg0123456"
		notice := `{"text":"[a4sx ipc-proxy notice] peer refused","failed":true}`
		goDir, pyDir := t.TempDir(), t.TempDir()
		for _, d := range []string{goDir, pyDir} {
			if err := os.WriteFile(filepath.Join(d, msgID+".json"), []byte(notice), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		payload := fmt.Sprintf(`{"tool_response":{"msg_id":%q}}`, msgID)
		goOut, goRC := LaunchHookWithWait(HookSenderNotice, []string{goDir}, strings.NewReader(payload), nil, 200*time.Millisecond)
		if goRC != 0 {
			t.Fatalf("Go sender-notice rc=%d", goRC)
		}
		script := fmt.Sprintf(`
import subprocess
res = subprocess.run([sys.executable, "-I", "-c", amdx._IPC_SENDER_HOOK_PY, %q], input=%q.encode("utf-8"), capture_output=True)
sys.stdout.write(res.stdout.decode("utf-8"))
`, pyDir, payload)
		pyOut := runPyAmdx(t, pyBin, amdxPath, script, nil)
		if strings.TrimSpace(goOut) != strings.TrimSpace(pyOut) {
			t.Fatalf("sender-notice output mismatch:\nGO: %q\nPY: %q", goOut, pyOut)
		}
	})

	t.Run("info_notice", func(t *testing.T) {
		notice := `{"text":"[a4sx ipc-proxy notice] peer reconnected"}`
		goDir, pyDir := t.TempDir(), t.TempDir()
		for _, d := range []string{goDir, pyDir} {
			if err := os.WriteFile(filepath.Join(d, "info-001.json"), []byte(notice), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		goOut, goRC := LaunchHook(HookInfoNotice, []string{goDir}, strings.NewReader(""), nil)
		if goRC != 0 {
			t.Fatalf("Go info-notice rc=%d", goRC)
		}
		script := fmt.Sprintf(`
import subprocess
res = subprocess.run([sys.executable, "-I", "-c", amdx._IPC_INFO_HOOK_PY, %q], input=b"", capture_output=True)
sys.stdout.write(res.stdout.decode("utf-8"))
`, pyDir)
		pyOut := runPyAmdx(t, pyBin, amdxPath, script, nil)
		if strings.TrimSpace(goOut) != strings.TrimSpace(pyOut) {
			t.Fatalf("info-notice output mismatch:\nGO: %q\nPY: %q", goOut, pyOut)
		}
	})
}

// TestParityMintRouteValidation compares Go cellModelOK / cellOperatorOK against Python
// amdx._cell_flag_value_ok("--model", ...) and amdx._cell_route(...) (B-1).
func TestParityMintRouteValidation(t *testing.T) {
	pyBin, amdxPath := findPython3AndAmdx(t)
	models := []string{
		"claude-sonnet-4-20250514",
		"claude-opus-4-5[1m]",
		"x&calc.exe&rem ",
		"--dangerously-skip-permissions",
		"sk-ant-1234567890abcdef",
		"a4sx_mpc_1234567890abcdef",
		"",
	}
	ops := []string{
		"op-team.1/v2",
		"op\r\nX-Evil: 1",
		"op with space",
		"sk-1234567890abcdef",
		"",
	}
	mJSON, _ := json.Marshal(models)
	oJSON, _ := json.Marshal(ops)
	script := fmt.Sprintf(`
models = json.loads(%q)
ops = json.loads(%q)
out = {
    "models": {m: bool(amdx._cell_flag_value_ok("--model", m)) for m in models},
    "ops": {o: (amdx._cell_route({"operator": o}) is not None) for o in ops},
}
sys.stdout.write(json.dumps(out))
`, string(mJSON), string(oJSON))
	pyRaw := runPyAmdx(t, pyBin, amdxPath, script, nil)
	var pyRes struct {
		Models map[string]bool `json:"models"`
		Ops    map[string]bool `json:"ops"`
	}
	if err := json.Unmarshal([]byte(pyRaw), &pyRes); err != nil {
		t.Fatalf("unmarshal python result: %v\nraw=%s", err, pyRaw)
	}
	for _, m := range models {
		if got, want := cellModelOK(m), pyRes.Models[m]; got != want {
			t.Errorf("model %q: Go cellModelOK=%v != Python _cell_flag_value_ok=%v", m, got, want)
		}
	}
	for _, o := range ops {
		if got, want := cellOperatorOK(o), pyRes.Ops[o]; got != want {
			t.Errorf("operator %q: Go cellOperatorOK=%v != Python _cell_route=%v", o, got, want)
		}
	}
}

// TestParityLocalLoginAndProxyEnv compares Go BuildLocalLoginEnv vs Python amdx._local_login_env
// and Go BuildProxyEnv vs Python's proxy_env scrubbing rules (N-2).
func TestParityLocalLoginAndProxyEnv(t *testing.T) {
	pyBin, amdxPath := findPython3AndAmdx(t)
	in := map[string]string{
		"PATH":                     "/usr/bin",
		"KEEP_ME":                  "value-ok",
		"ANTHROPIC_API_KEY":        "sk-ant-parity-secret",
		"ANTHROPIC_AUTH_TOKEN":     "tok-parity-secret",
		"ANTHROPIC_BASE_URL":       "http://127.0.0.1:9999",
		"ANTHROPIC_CUSTOM_HEADERS": "X-Test: 1",
		"EMIT_TOKEN_FILE":          "/tmp/emit.tok",
		"POLARIS_OLD":              "1",
		"AMDX_OLD":                 "2",
		"AGENT_MDX_OLD":            "3",
		"LEAK_CARRIER":             "prefix-upstream-canary-999-suffix",
	}
	inJSON, _ := json.Marshal(in)
	script := fmt.Sprintf(`
env = json.loads(%q)
ll_env, ll_had = amdx._local_login_env(env)
api_key = "upstream-canary-999"
proxy_env = {k: v for k, v in env.items() if not (api_key and api_key in v)}
for k in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_CUSTOM_HEADERS", "EMIT_TOKEN_FILE"):
    proxy_env.pop(k, None)
sys.stdout.write(json.dumps({
    "ll_keys": sorted(ll_env.keys()),
    "ll_had": sorted(ll_had),
    "proxy_keys": sorted(proxy_env.keys()),
}))
`, string(inJSON))
	pyRaw := runPyAmdx(t, pyBin, amdxPath, script, nil)
	var pyRes struct {
		LLKeys    []string `json:"ll_keys"`
		LLHad     []string `json:"ll_had"`
		ProxyKeys []string `json:"proxy_keys"`
	}
	if err := json.Unmarshal([]byte(pyRaw), &pyRes); err != nil {
		t.Fatalf("unmarshal python result: %v\nraw=%s", err, pyRaw)
	}

	goLL, goHad := BuildLocalLoginEnv(in)
	delete(goLL, ClaudeSecureStorageEnv) // Go forces ClaudeSecureStorageEnv directly inside BuildLocalLoginEnv
	var goLLKeys []string
	for k := range goLL {
		goLLKeys = append(goLLKeys, k)
	}
	slices.Sort(goLLKeys)
	if !slices.Equal(goLLKeys, pyRes.LLKeys) {
		t.Fatalf("BuildLocalLoginEnv keys mismatch: go=%v py=%v", goLLKeys, pyRes.LLKeys)
	}
	if !slices.Equal(goHad, pyRes.LLHad) {
		t.Fatalf("BuildLocalLoginEnv scrubbed mismatch: go=%v py=%v", goHad, pyRes.LLHad)
	}

	var proxyIn []string
	for k, v := range in {
		proxyIn = append(proxyIn, k+"="+v)
	}
	goProxy := BuildProxyEnv(proxyIn, "upstream-canary-999")
	var goProxyKeys []string
	for _, kv := range goProxy {
		k, _, _ := strings.Cut(kv, "=")
		goProxyKeys = append(goProxyKeys, k)
	}
	slices.Sort(goProxyKeys)
	if !slices.Equal(goProxyKeys, pyRes.ProxyKeys) {
		t.Fatalf("BuildProxyEnv keys mismatch: go=%v py=%v", goProxyKeys, pyRes.ProxyKeys)
	}
}
