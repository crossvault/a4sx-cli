package launch

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func findPython(t *testing.T) string {
	t.Helper()
	names := []string{"python3", "python"}
	if runtime.GOOS == "windows" {
		names = []string{"python", "python3"}
	}
	var cands []string
	for _, name := range names {
		if p, err := exec.LookPath(name); err == nil {
			cands = append(cands, p)
		}
	}
	// Scan every PATH entry so a leading WindowsApps Store stub (rc=9009) cannot shadow real Python.
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		for _, name := range names {
			exe := name
			if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(exe), ".exe") {
				exe += ".exe"
			}
			p := filepath.Join(dir, exe)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				cands = append(cands, p)
			}
		}
	}
	seen := make(map[string]bool, len(cands))
	for _, p := range cands {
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
			return p
		}
	}
	t.Skip("python not available for differential test")
	return ""
}

func repoAmdxPath(t *testing.T) string {
	t.Helper()
	p := filepath.Join("..", "..", "..", "cli", "amdx.py")
	abs, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(abs); err != nil {
		t.Skipf("cli/amdx.py not found at %s", abs)
	}
	return abs
}

// runPythonExpr runs Python with production hook flags (-I -c, no -X utf8: N3).
func runPythonExpr(t *testing.T, py, script, stdin string, args ...string) (string, int) {
	t.Helper()
	cmdArgs := append([]string{"-I", "-c", script}, args...)
	cmd := exec.Command(py, cmdArgs...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	rc := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			rc = ee.ExitCode()
		} else {
			t.Fatalf("python exec failed: %v (stderr=%s)", err, errBuf.String())
		}
	}
	return strings.ReplaceAll(out.String(), "\r\n", "\n"), rc
}

func runPythonUTF8(t *testing.T, py, script string, args ...string) (string, int) {
	t.Helper()
	cmdArgs := append([]string{"-I", "-X", "utf8", "-c", script}, args...)
	cmd := exec.Command(py, cmdArgs...)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	rc := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			rc = ee.ExitCode()
		} else {
			t.Fatalf("python exec failed: %v (stderr=%s)", err, errBuf.String())
		}
	}
	if rc != 0 && errBuf.Len() > 0 {
		t.Logf("python stderr: %s", errBuf.String())
	}
	return strings.ReplaceAll(out.String(), "\r\n", "\n"), rc
}

func extractPyHookScript(t *testing.T, py, amdxPath, varName string) string {
	t.Helper()
	loader := `import importlib.util, sys
spec = importlib.util.spec_from_file_location("amdx", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
sys.stdout.write(getattr(mod, sys.argv[2]))`
	out, rc := runPythonUTF8(t, py, loader, amdxPath, varName)
	if rc != 0 || out == "" {
		t.Fatalf("failed to extract %s from amdx.py (rc=%d)", varName, rc)
	}
	return out
}

func TestDifferentialWriteAskHookVsPython(t *testing.T) {
	py := findPython(t)
	amdx := repoAmdxPath(t)
	pyScript := extractPyHookScript(t, py, amdx, "_IPC_WRITE_HOOK_PY")

	root := t.TempDir()
	proj := filepath.Join(root, "proj")
	home := filepath.Join(root, "home")
	_ = os.MkdirAll(proj, 0o700)
	_ = os.MkdirAll(home, 0o700)
	projReal := realPath(proj)
	homeReal := realPath(home)
	reason := "a4sx: write outside needs OK"

	cases := []struct {
		name  string
		cwd   string
		home  string
		stdin string
	}{
		{"inside_abs", projReal, homeReal, `{"tool_input":{"file_path":` + mustJSON(filepath.Join(projReal, "a.go")) + `}}`},
		{"outside_abs", projReal, homeReal, `{"tool_input":{"file_path":` + mustJSON(filepath.Join(root, "escape.go")) + `}}`},
		{"relative_inside", projReal, homeReal, `{"tool_input":{"file_path":"sub/b.go"}}`},
		{"relative_escape", projReal, homeReal, `{"tool_input":{"file_path":"../escape.go"}}`},
		{"notebook_outside", projReal, homeReal, `{"tool_input":{"notebook_path":` + mustJSON(filepath.Join(root, "x.ipynb")) + `}}`},
		{"empty_path", projReal, homeReal, `{"tool_input":{}}`},
		{"malformed_json", projReal, homeReal, `{not json`},
		{"home_dotfile", homeReal, homeReal, `{"tool_input":{"file_path":` + mustJSON(filepath.Join(homeReal, ".bashrc")) + `}}`},
		{"home_bin", homeReal, homeReal, `{"tool_input":{"file_path":` + mustJSON(filepath.Join(homeReal, "bin", "tool")) + `}}`},
		{"home_launchagents", homeReal, homeReal, `{"tool_input":{"file_path":` + mustJSON(filepath.Join(homeReal, "Library", "LaunchAgents", "a.plist")) + `}}`},
		{"home_normal_subdir", homeReal, homeReal, `{"tool_input":{"file_path":` + mustJSON(filepath.Join(homeReal, "work", "a.txt")) + `}}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pyOut, pyRC := runPythonExpr(t, py, pyScript, tc.stdin, tc.cwd, reason, tc.home)
			goOut, goRC := LaunchHook(HookWriteAsk, []string{tc.cwd, reason, tc.home}, strings.NewReader(tc.stdin), nil)
			if goRC != pyRC || goOut != pyOut {
				t.Fatalf("mismatch for %s:\n  go (rc=%d): %q\n  py (rc=%d): %q", tc.name, goRC, goOut, pyRC, pyOut)
			}
		})
	}
}

func TestDifferentialSenderNoticeHookVsPython(t *testing.T) {
	py := findPython(t)
	amdx := repoAmdxPath(t)
	pyScript := extractPyHookScript(t, py, amdx, "_IPC_SENDER_HOOK_PY")

	cases := []struct {
		name   string
		msgID  string
		notice map[string]any
		seen   []string
	}{
		{"ok_notice", "msg_12345678", map[string]any{"text": NoticePrefix + "queued for delivery"}, nil},
		{"failed_block", "msg_87654321", map[string]any{"text": NoticePrefix + "peer offline", "failed": true}, nil},
		{"info_prefix_ignored", "info-12345678", map[string]any{"text": NoticePrefix + "should not take"}, nil},
		{"bad_prefix_ignored", "msg_badpfx12", map[string]any{"text": "forged notice"}, nil},
		{"unprintable_ignored", "msg_unprint1", map[string]any{"text": NoticePrefix + "bad\x00char"}, nil},
		{"too_long_ignored", "msg_toolong1", map[string]any{"text": NoticePrefix + strings.Repeat("x", 2001)}, nil},
		{"seen_no_notice", "msg_seenonly", nil, []string{"msg_seenonly"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dirGo, dirPy := t.TempDir(), t.TempDir()
			for _, d := range []string{dirGo, dirPy} {
				if tc.notice != nil {
					b, _ := json.Marshal(tc.notice)
					_ = os.WriteFile(filepath.Join(d, tc.msgID+".json"), b, 0o600)
				}
				if tc.seen != nil {
					b, _ := json.Marshal(tc.seen)
					_ = os.WriteFile(filepath.Join(d, "seen.json"), b, 0o600)
				}
			}
			stdin := `{"tool_response":{"msg_id":` + mustJSON(tc.msgID) + `}}`
			pyOut, pyRC := runPythonExpr(t, py, pyScript, stdin, dirPy)
			goOut, goRC := LaunchHookWithWait(HookSenderNotice, []string{dirGo}, strings.NewReader(stdin), nil, 200*time.Millisecond)
			if goRC != pyRC || goOut != pyOut {
				t.Fatalf("mismatch for %s:\n  go (rc=%d): %q\n  py (rc=%d): %q", tc.name, goRC, goOut, pyRC, pyOut)
			}
		})
	}
}

func TestDifferentialInfoNoticeHookVsPython(t *testing.T) {
	py := findPython(t)
	amdx := repoAmdxPath(t)
	pyScript := extractPyHookScript(t, py, amdx, "_IPC_INFO_HOOK_PY")

	makeLen := func(n int, ch string) string { return NoticePrefix + strings.Repeat(ch, n-len(NoticePrefix)) }

	cases := []struct {
		name  string
		files map[string]any
	}{
		{"empty", nil},
		{"two_sorted_and_one_invalid", map[string]any{
			"info-001-a.json": map[string]any{"text": NoticePrefix + "first notice"},
			"info-002-b.json": map[string]any{"text": "bad prefix skipped"},
			"info-003-c.json": map[string]any{"text": NoticePrefix + "second notice"},
		}},
		// N1: exact 8000 boundary (4 x 2000 = 8000 -> all 4 taken, 0 remain).
		{"exact_8000_all_taken", map[string]any{
			"info-001.json": map[string]any{"text": makeLen(2000, "a")},
			"info-002.json": map[string]any{"text": makeLen(2000, "b")},
			"info-003.json": map[string]any{"text": makeLen(2000, "c")},
			"info-004.json": map[string]any{"text": makeLen(2000, "d")},
		}},
		// N1: 8001 boundary (4 x 2000 + 25 = 8025 > 8000 -> 4 taken, 5th stays on disk;
		// and 3 x 2000 + 1975 + 26 = 8001 -> 5th stays on disk).
		{"boundary_8001_puts_overflow_back", map[string]any{
			"info-001.json": map[string]any{"text": makeLen(2000, "a")},
			"info-002.json": map[string]any{"text": makeLen(2000, "b")},
			"info-003.json": map[string]any{"text": makeLen(2000, "c")},
			"info-004.json": map[string]any{"text": makeLen(1975, "d")},
			"info-005.json": map[string]any{"text": makeLen(26, "e")},
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dirGo, dirPy := t.TempDir(), t.TempDir()
			for _, d := range []string{dirGo, dirPy} {
				for k, v := range tc.files {
					b, _ := json.Marshal(v)
					_ = os.WriteFile(filepath.Join(d, k), b, 0o600)
				}
			}
			pyOut, pyRC := runPythonExpr(t, py, pyScript, "", dirPy)
			goOut, goRC := LaunchHook(HookInfoNotice, []string{dirGo}, strings.NewReader(""), nil)
			if goRC != pyRC || goOut != pyOut {
				t.Fatalf("mismatch for %s:\n  go (rc=%d): %q\n  py (rc=%d): %q", tc.name, goRC, goOut, pyRC, pyOut)
			}
			goRem := sortedDirNames(dirGo)
			pyRem := sortedDirNames(dirPy)
			if strings.Join(goRem, ",") != strings.Join(pyRem, ",") {
				t.Fatalf("remaining files mismatch: go=%v py=%v", goRem, pyRem)
			}
		})
	}
}

var hookCmdRe = regexp.MustCompile(`"command": "([^"\\]|\\.)*"`)

// normalizeHookCommands replaces ONLY the "command" string values inside hooks while
// keeping key order, indentation, matchers, timeouts, and every other byte verbatim (S4).
func normalizeHookCommands(s string) string {
	return hookCmdRe.ReplaceAllString(s, `"command": "<HOOK_CMD>"`)
}

func TestDifferentialSettingsAndPromptVsPython(t *testing.T) {
	py := findPython(t)
	amdx := repoAmdxPath(t)

	tmp := t.TempDir()
	ovGo := filepath.Join(tmp, "ov-go")
	ovPy := filepath.Join(tmp, "ov-py")
	cwd := filepath.Join(tmp, "proj")
	sdir := filepath.Join(tmp, "sender")
	secStore := filepath.Join(tmp, "secstore")
	for _, d := range []string{ovGo, ovPy, cwd, sdir, secStore} {
		_ = os.MkdirAll(d, 0o700)
	}
	if cli.Win() {
		_ = os.MkdirAll(envOr("LOCALAPPDATA", filepath.Join(cli.Home(), "AppData", "Local")), 0o755)
	}
	// B3: verify CLAUDE_SECURESTORAGE_CONFIG_DIR parity!
	t.Setenv("CLAUDE_SECURESTORAGE_CONFIG_DIR", secStore)

	suCwd := filepath.Join(suRoot(), "subproj")
	_ = os.MkdirAll(suCwd, 0o700)

	cases := []struct {
		name string
		opts SettingsOptions
	}{
		{"mesh_sandbox_autoallow_sender", SettingsOptions{
			Overlay: ovGo, Name: "cell01", Island: "isl-123456",
			Port: 43210, Secret: "sec_parity_123", Sandbox: true, Cwd: cwd,
			Mesh: true, AutoAllowMessages: true, SenderDir: sdir, SkipGoInstallDenies: true,
		}},
		{"nonmesh_nosandbox_headless", SettingsOptions{
			Overlay: ovGo, Name: "cell01", Island: "isl-123456",
			Port: 43210, Secret: "sec_parity_123", Sandbox: false, Cwd: cwd,
			Mesh: false, Headless: true, SkipGoInstallDenies: true,
		}},
		{"local_login_host_held", SettingsOptions{
			Overlay: ovGo, Name: "cell01", Island: "isl-123456",
			Port: 0, Sandbox: true, Cwd: cwd,
			Mesh: false, HostHeld: true, SkipGoInstallDenies: true,
		}},
		{"mesh_writes_optout_and_keyref", SettingsOptions{
			Overlay: ovGo, Name: "cell01", Island: "isl-123456",
			Port: 43210, Secret: "sec_parity_123", Sandbox: true, Cwd: cwd,
			Mesh: true, AutoAllowMessages: true, SenderDir: sdir,
			Cfg: map[string]any{
				"ipc":       map[string]any{IpcWritesKey: true},
				"reasoning": map[string]any{"key_ref": "file:~/my-key.txt"},
			},
			SkipGoInstallDenies: true,
		}},
		{"mesh_writes_optin_false", SettingsOptions{
			Overlay: ovGo, Name: "cell01", Island: "isl-123456",
			Port: 43210, Secret: "sec_parity_123", Sandbox: true, Cwd: cwd,
			Mesh: true, AutoAllowMessages: true, SenderDir: sdir,
			Cfg: map[string]any{
				"ipc": map[string]any{IpcWritesKey: false},
			},
			SkipGoInstallDenies: true,
		}},
		{"mesh_writes_optin_false_no_autoallow", SettingsOptions{
			Overlay: ovGo, Name: "cell01", Island: "isl-123456",
			Port: 43210, Secret: "sec_parity_123", Sandbox: true, Cwd: cwd,
			Mesh: true, AutoAllowMessages: false,
			Cfg: map[string]any{
				"ipc": map[string]any{IpcWritesKey: false},
			},
			SkipGoInstallDenies: true,
		}},
		{"mesh_autoallow_default_no_sender", SettingsOptions{
			Overlay: ovGo, Name: "cell01", Island: "isl-123456",
			Port: 43210, Secret: "sec_parity_123", Sandbox: true, Cwd: cwd,
			Mesh: true, AutoAllowMessages: true,
			SkipGoInstallDenies: true,
		}},
		{"mesh_cwd_inside_suroot", SettingsOptions{
			Overlay: ovGo, Name: "cell01", Island: "isl-123456",
			Port: 43210, Secret: "sec_parity_123", Sandbox: true, Cwd: suCwd,
			Mesh: true, SkipGoInstallDenies: true,
		}},
	}

	pyRunner := `import importlib.util, json, os, sys
spec = importlib.util.spec_from_file_location("amdx", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
if os.name != "nt" and os.environ.get("XDG_RUNTIME_DIR"):
    mod._ipc_runtime_base = lambda: os.environ["XDG_RUNTIME_DIR"]
a = json.loads(sys.argv[2])
if a.get("skip_go") and hasattr(mod, "_go_install_protected_paths"):
    mod._go_install_protected_paths = lambda: ([], [])
p = mod._ipc_settings(
    a["ov"], a["name"], a["island"], a["port"], a["secret"], a["sandbox"], None, a["cwd"],
    ({"mesh_name": "prod", "cell": {"name": a["name"]}} if a["mesh"] else None),
    a["cfg"], a["auto_allow"], a["host_held"], a["headless"], a["sender_dir"] or None
)
with open(p, encoding="utf-8") as f:
    sys.stdout.write(f.read())`

	normPy := func(pyRaw string) string {
		s := strings.ReplaceAll(pyRaw, filepath.ToSlash(ovPy), filepath.ToSlash(ovGo))
		if cli.Win() {
			s = strings.ReplaceAll(s, strings.ToLower(ovPy[:1])+filepath.ToSlash(ovPy[2:]), strings.ToLower(ovGo[:1])+filepath.ToSlash(ovGo[2:]))
			s = strings.ReplaceAll(s, strings.ToUpper(ovPy[:1])+filepath.ToSlash(ovPy[2:]), strings.ToUpper(ovGo[:1])+filepath.ToSlash(ovGo[2:]))
		}
		return s
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var portAny any
			var secAny any
			if tc.opts.Port > 0 {
				portAny = tc.opts.Port
				secAny = tc.opts.Secret
			}
			argBase := map[string]any{
				"ov": ovPy, "name": tc.opts.Name, "island": tc.opts.Island,
				"port": portAny, "secret": secAny, "sandbox": tc.opts.Sandbox,
				"cwd": tc.opts.Cwd, "mesh": tc.opts.Mesh, "cfg": tc.opts.Cfg,
				"auto_allow": tc.opts.AutoAllowMessages, "host_held": tc.opts.HostHeld,
				"headless": tc.opts.Headless, "sender_dir": tc.opts.SenderDir,
				"skip_go": true,
			}
			pyRaw, rc := runPythonUTF8(t, py, pyRunner, amdx, mustJSON(argBase))
			if rc != 0 {
				t.Fatalf("python _ipc_settings failed (rc=%d, out=%s)", rc, pyRaw)
			}
			pyNorm := normPy(pyRaw)
			goObj, err := RenderSettings(tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			goRaw := FormatSettingsJSON(goObj)
			// S4: full byte-for-byte comparison (key order, 2-space indent, hooks matcher & timeout),
			// normalizing ONLY the hook command strings.
			if normalizeHookCommands(goRaw) != normalizeHookCommands(pyNorm) {
				t.Fatalf("byte-for-byte settings mismatch for %s:\n--- PY ---\n%s\n--- GO ---\n%s",
					tc.name, normalizeHookCommands(pyNorm), normalizeHookCommands(goRaw))
			}

			// Also verify default Go settings (SkipGoInstallDenies=false) are a strict superset of
			// Python's full settings including #3387 Go install denies.
			argBase["skip_go"] = false
			pyFullRaw, rc := runPythonUTF8(t, py, pyRunner, amdx, mustJSON(argBase))
			if rc != 0 {
				t.Fatalf("python full _ipc_settings failed (rc=%d, out=%s)", rc, pyFullRaw)
			}
			fullOpts := tc.opts
			fullOpts.SkipGoInstallDenies = false
			goFullObj, err := RenderSettings(fullOpts)
			if err != nil {
				t.Fatal(err)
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
			if err := json.Unmarshal([]byte(normPy(pyFullRaw)), &pyDoc); err != nil {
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
		})
	}

	// Differential prompt test (_cell_launch_line_args).
	pyPromptRunner := `import importlib.util, sys
spec = importlib.util.spec_from_file_location("amdx", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
flags, _ = mod._cell_launch_line_args(sys.argv[2], {"mesh": {"mesh_name": "prod", "cell": {"name": "cell01"}}}, [])
with open(flags[1], encoding="utf-8") as f:
    sys.stdout.write(f.read())`
	pyPrompt, rc := runPythonUTF8(t, py, pyPromptRunner, amdx, ovPy)
	if rc != 0 {
		t.Fatalf("python _cell_launch_line_args failed (rc=%d)", rc)
	}
	goFlags, _, err := PrepareCellPromptArgs(ovGo, CellPromptInput{IsMesh: true, CellName: "cell01", MeshName: "prod"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	goPromptBytes, err := os.ReadFile(goFlags[1])
	if err != nil {
		t.Fatal(err)
	}
	if string(goPromptBytes) != pyPrompt {
		t.Fatalf("a4sx-cell-prompt.md mismatch:\n  go=%q\n  py=%q", string(goPromptBytes), pyPrompt)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
