package launch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestWinRuleForms(t *testing.T) {
	got := WinRuleForms(`C:\Users\alice\AppData\Local\a4sx`)
	want := []string{"/c/Users/alice/AppData/Local/a4sx", "/C/Users/alice/AppData/Local/a4sx"}
	if !slices.Equal(got, want) {
		t.Fatalf("WinRuleForms=%v want %v", got, want)
	}
	unc := WinRuleForms(`\\server\share\dir`)
	if !slices.Equal(unc, []string{"//server/share/dir"}) {
		t.Fatalf("UNC WinRuleForms=%v", unc)
	}
}

func TestRenderSettingsModesAndGoInstallDenies(t *testing.T) {
	tmp := t.TempDir()
	ov := filepath.Join(tmp, "ov")
	cwd := filepath.Join(tmp, "proj")
	sdir := filepath.Join(tmp, "sender")
	_ = os.MkdirAll(ov, 0o700)
	_ = os.MkdirAll(cwd, 0o700)
	_ = os.MkdirAll(sdir, 0o700)
	exe := filepath.Join(tmp, "Programs", "a4sx", "native", "a4sx.exe")

	opts := SettingsOptions{
		Overlay:           ov,
		Name:              "cell01",
		Island:            "isl-123456",
		Port:              43210,
		Secret:            "tok_launch_secret_value",
		Sandbox:           true,
		Cwd:               cwd,
		Mesh:              true,
		Cfg:               map[string]any{"ipc": map[string]any{IpcWritesKey: false}},
		AutoAllowMessages: true,
		SenderDir:         sdir,
		ExePath:           exe,
	}
	path, err := WriteSettings(opts)
	if err != nil {
		t.Fatalf("WriteSettings failed: %v", err)
	}
	// Private permissions check (the review #6 + S3: exact 0600 on POSIX, catches 0644).
	if !cli.PrivateFileOK(path) {
		t.Fatalf("a4sx-settings.json is not private: %s", path)
	}
	if !cli.Win() {
		fi, err := os.Lstat(path)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("a4sx-settings.json mode=%v err=%v, want 0600", fi.Mode().Perm(), err)
		}
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(raw), "{\n  \"env\": {") {
		t.Fatalf("expected 2-space indent with env first:\n%s", string(raw[:min(len(raw), 120)]))
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	env := doc["env"].(map[string]any)
	if env["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:43210" || env["ANTHROPIC_AUTH_TOKEN"] != "tok_launch_secret_value" || env["A4SX_HARNESS"] != "1" || env["A4SX_MESH_SESSION"] != "1" {
		t.Fatalf("unexpected env: %v", env)
	}
	if doc["crossSessionInbound"] != "accept" {
		t.Fatalf("expected crossSessionInbound=accept, got %v", doc["crossSessionInbound"])
	}
	// Verify Go install protection (the review #4 + Programs\a4sx\native\).
	perms := doc["permissions"].(map[string]any)
	rawDeny := perms["deny"].([]any)
	deny := make([]string, len(rawDeny))
	for i, v := range rawDeny {
		deny[i] = v.(string)
	}
	// Part A: no Bash(...) deny rules are emitted.
	for _, r := range deny {
		if strings.HasPrefix(r, "Bash(") {
			t.Fatalf("unexpected Bash deny rule emitted: %q", r)
		}
	}
	// Verify Edit denies cover the Go exe & native dir, and Read denies do NOT (#3387: launcher readable).
	exeForm := PathForms(exe)[0]
	nativeDirForm := PathForms(filepath.Dir(exe))[0]
	for _, want := range []string{
		"Edit(/" + exeForm + ")",
		"Edit(/" + nativeDirForm + "/**)",
	} {
		if !slices.Contains(deny, want) {
			t.Fatalf("missing Go install write-deny rule %q", want)
		}
	}
	for _, forbid := range []string{
		"Read(/" + exeForm + ")",
		"Read(/" + nativeDirForm + ")",
		"Read(/" + nativeDirForm + "/**)",
	} {
		if slices.Contains(deny, forbid) {
			t.Fatalf("Go install path must NOT be in Read deny (blocks `a4sx cell diagnose`): %q", forbid)
		}
	}
	// Verify native Go hook commands (no python).
	hooks := doc["hooks"].(map[string]any)
	preCmd := hooks["PreToolUse"].([]any)[0].(map[string]any)["hooks"].([]any)[0].(map[string]any)["command"].(string)
	postCmd := hooks["PostToolUse"].([]any)[0].(map[string]any)["hooks"].([]any)[0].(map[string]any)["command"].(string)
	infoCmd := hooks["UserPromptSubmit"].([]any)[0].(map[string]any)["hooks"].([]any)[0].(map[string]any)["command"].(string)
	if !strings.Contains(preCmd, "launch-hook write-ask") || !strings.Contains(preCmd, "|| printf '%s\\n'") {
		t.Fatalf("unexpected PreToolUse hook cmd: %s", preCmd)
	}
	if !strings.Contains(postCmd, "launch-hook sender-notice") || !strings.HasSuffix(postCmd, " || true") {
		t.Fatalf("unexpected PostToolUse hook cmd: %s", postCmd)
	}
	if !strings.Contains(infoCmd, "launch-hook info-notice") || !strings.HasSuffix(infoCmd, " || true") {
		t.Fatalf("unexpected UserPromptSubmit hook cmd: %s", infoCmd)
	}

	// Headless without auto-allow -> crossSessionInbound=hold; Port=0 -> no ANTHROPIC_*.
	obj2, err := RenderSettings(SettingsOptions{Overlay: ov, Name: "cell01", Island: "isl-123456", Headless: true})
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := obj2.Get("crossSessionInbound"); v != "hold" {
		t.Fatalf("expected hold, got %v", v)
	}
	if _, has := obj2.Get("sandbox"); has {
		t.Fatal("sandbox should be omitted when Sandbox=false")
	}
}

func TestWritesAskedMatrixAndDefaultNoHook(t *testing.T) {
	cases := []struct {
		name      string
		autoAllow bool
		cfg       map[string]any
		want      bool
	}{
		{"nil_cfg_autoallow", true, nil, false},
		{"empty_cfg_autoallow", true, map[string]any{}, false},
		{"missing_key_autoallow", true, map[string]any{"ipc": map[string]any{}}, false},
		{"explicit_true_autoallow", true, map[string]any{"ipc": map[string]any{IpcWritesKey: true}}, false},
		{"explicit_false_autoallow", true, map[string]any{"ipc": map[string]any{IpcWritesKey: false}}, true},
		{"explicit_false_no_autoallow", false, map[string]any{"ipc": map[string]any{IpcWritesKey: false}}, false},
		{"explicit_true_no_autoallow", false, map[string]any{"ipc": map[string]any{IpcWritesKey: true}}, false},
		{"missing_no_autoallow", false, nil, false},
		{"nonbool_string_false", true, map[string]any{"ipc": map[string]any{IpcWritesKey: "false"}}, false},
		{"nonbool_int_zero", true, map[string]any{"ipc": map[string]any{IpcWritesKey: 0}}, false},
		{"nonbool_nil", true, map[string]any{"ipc": map[string]any{IpcWritesKey: nil}}, false},
	}
	tmp := t.TempDir()
	ov, cwd := filepath.Join(tmp, "ov"), filepath.Join(tmp, "proj")
	_ = os.MkdirAll(ov, 0o700)
	_ = os.MkdirAll(cwd, 0o700)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := WritesAsked(tc.autoAllow, tc.cfg); got != tc.want {
				t.Fatalf("WritesAsked(%v, %v) = %v, want %v", tc.autoAllow, tc.cfg, got, tc.want)
			}
			obj, err := RenderSettings(SettingsOptions{
				Overlay: ov, Name: "cell01", Island: "isl-123456",
				Cwd: cwd, Cfg: tc.cfg, AutoAllowMessages: tc.autoAllow,
			})
			if err != nil {
				t.Fatalf("RenderSettings: %v", err)
			}
			var doc map[string]any
			if err := json.Unmarshal([]byte(FormatSettingsJSON(obj)), &doc); err != nil {
				t.Fatal(err)
			}
			hooks, hasHooks := doc["hooks"].(map[string]any)
			if tc.want {
				if !hasHooks {
					t.Fatalf("expected hooks with PreToolUse, got none")
				}
				pre, ok := hooks["PreToolUse"].([]any)
				if !ok || len(pre) != 1 {
					t.Fatalf("expected 1 PreToolUse entry, got %v", hooks["PreToolUse"])
				}
			} else {
				if hasHooks {
					t.Fatalf("expected NO hooks at all (no write-ask hook in default/true/off cases), got %v", hooks)
				}
			}
		})
	}
}

func TestLauncherReadableRegression(t *testing.T) {
	// #3387 / #3390: Go install binaries must be write-denied (Edit / denyWrite) so a cell
	// cannot replace them, but MUST remain readable (not in Read / denyRead) so a sandboxed
	// cell can run `a4sx cell diagnose`.
	tmp := t.TempDir()
	ov := filepath.Join(tmp, "ov")
	cwd := filepath.Join(tmp, "proj")
	_ = os.MkdirAll(ov, 0o700)
	_ = os.MkdirAll(cwd, 0o700)
	exe := filepath.Join(tmp, "Programs", "a4sx", "native", "a4sx.exe")

	for _, mesh := range []bool{false, true} {
		obj, err := RenderSettings(SettingsOptions{
			Overlay: ov, Name: "cell01", Island: "isl-123456",
			Port: 43210, Secret: "sec", Sandbox: true, Cwd: cwd,
			Mesh: mesh, ExePath: exe,
		})
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(FormatSettingsJSON(obj)), &doc); err != nil {
			t.Fatal(err)
		}
		toStrs := func(v any) []string {
			arr, _ := v.([]any)
			out := make([]string, len(arr))
			for i, x := range arr {
				out[i], _ = x.(string)
			}
			return out
		}
		deny := toStrs(doc["permissions"].(map[string]any)["deny"])
		fs := doc["sandbox"].(map[string]any)["filesystem"].(map[string]any)
		denyWrite := toStrs(fs["denyWrite"])
		denyRead := toStrs(fs["denyRead"])

		exeForms := PathForms(exe)
		dirForms := PathForms(filepath.Dir(exe))
		for _, f := range append(exeForms, dirForms...) {
			if !slices.Contains(denyWrite, f) {
				t.Fatalf("mesh=%v: expected %q in sandbox.filesystem.denyWrite", mesh, f)
			}
			if slices.Contains(denyRead, f) {
				t.Fatalf("mesh=%v: Go install path %q must NOT be in sandbox.filesystem.denyRead", mesh, f)
			}
			if slices.Contains(deny, "Read(/"+f+")") || slices.Contains(deny, "Read(/"+f+"/**)") {
				t.Fatalf("mesh=%v: Go install path %q must NOT be in permissions.deny Read rules", mesh, f)
			}
		}
		// Default OS install dir (Programs\a4sx on Windows, ~/.local/share/a4sx/app on Unix) must also stay readable.
		goDirs, _ := GoInstallProtectedPaths("")
		for _, d := range goDirs {
			if strings.HasPrefix(d, cli.StateA4sx()+string(os.PathSeparator)) {
				continue // state subdirs (plugin/attach) are inside state/a4sx and may be read-denied in mesh
			}
			for _, f := range PathForms(d) {
				if !slices.Contains(denyWrite, f) {
					t.Fatalf("mesh=%v: expected Go install dir %q in denyWrite", mesh, f)
				}
				if slices.Contains(denyRead, f) {
					t.Fatalf("mesh=%v: Go install dir %q must NOT be in denyRead", mesh, f)
				}
			}
		}
	}
}

func TestGoInstallDenyUnionExhaustive(t *testing.T) {
	// S5: pin EVERY #3387 Go-install write-deny entry (plus Bash wildcards) so removing any
	// single entry fails this test.
	tmp := t.TempDir()
	ov, cwd := filepath.Join(tmp, "ov"), filepath.Join(tmp, "proj")
	binDir, pbin := filepath.Join(tmp, "custom-bin"), filepath.Join(tmp, "custom-proxy")
	_ = os.MkdirAll(ov, 0o700)
	_ = os.MkdirAll(cwd, 0o700)
	t.Setenv("A4SX_BIN_DIR", binDir)
	t.Setenv("A4SX_IPC_PROXY_BIN", pbin)
	if !cli.Win() {
		t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "xdg-data"))
	}

	obj, err := RenderSettings(SettingsOptions{
		Overlay: ov, Name: "cell01", Island: "isl-123456",
		Port: 43210, Secret: "sec", Sandbox: true, Cwd: cwd, Mesh: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(FormatSettingsJSON(obj)), &doc); err != nil {
		t.Fatal(err)
	}
	rawDeny := doc["permissions"].(map[string]any)["deny"].([]any)
	deny := make([]string, len(rawDeny))
	for i, v := range rawDeny {
		deny[i] = v.(string)
	}

	home, st := cli.Home(), cli.StateA4sx()
	var wantDirs, wantFiles []string
	if cli.Win() {
		local := envOr("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
		wantDirs = append(wantDirs, filepath.Join(local, "Programs", "a4sx"))
		// Windows A4SX_BIN_DIR must deny by binary name, NOT blanket-deny the shared folder (#3387).
		for _, n := range []string{"a4sx", "a4sx.exe", "a4sx.cmd", "amdx", "amdx.cmd", "a4sx-ipc-proxy", "a4sx-ipc-proxy.exe"} {
			wantFiles = append(wantFiles, filepath.Join(binDir, n))
		}
		if slices.Contains(deny, "Edit(/"+PathForms(binDir)[0]+"/**)") {
			t.Fatalf("Windows A4SX_BIN_DIR must NOT be blanket-denied as a folder: %s", binDir)
		}
	} else {
		wantDirs = append(wantDirs,
			filepath.Join(tmp, "xdg-data", "a4sx", "app"),
			filepath.Join(home, ".local", "share", "a4sx", "app"),
		)
		for _, bd := range []string{binDir, filepath.Join(home, ".local", "bin"), "/usr/local/bin"} {
			for _, n := range []string{"a4sx", "amdx", "a4sx-ipc-proxy"} {
				wantFiles = append(wantFiles, filepath.Join(bd, n))
			}
		}
		wantFiles = append(wantFiles, "/usr/local/libexec/a4sx/a4sx-ipc-proxy")
	}
	wantFiles = append(wantFiles, pbin)
	wantDirs = append(wantDirs,
		filepath.Join(home, ".gemini", "config", "plugins", "a4sx-mesh"),
		filepath.Join(home, ".gemini", "antigravity", "plugins", "a4sx-mesh"),
		filepath.Join(st, "claude-code-plugin"),
		filepath.Join(st, "agy-plugin"),
		filepath.Join(st, "attach"),
	)
	for _, d := range wantDirs {
		f := PathForms(d)[0]
		if !slices.Contains(deny, "Edit(/"+f+")") || !slices.Contains(deny, "Edit(/"+f+"/**)") {
			t.Fatalf("missing Go-install Edit dir deny for %s (form %s)", d, f)
		}
	}
	for _, file := range wantFiles {
		f := PathForms(file)[0]
		if !slices.Contains(deny, "Edit(/"+f+")") {
			t.Fatalf("missing Go-install Edit file deny for %s (form %s)", file, f)
		}
	}
	// Part A: no Bash(...) deny rules are emitted (Edit denies above stay intact).
	for _, r := range deny {
		if strings.HasPrefix(r, "Bash(") {
			t.Fatalf("unexpected Bash deny rule emitted: %q", r)
		}
	}
}

func TestKnownSecretNeverLeaks(t *testing.T) {
	// Drive every error, prompt, hook, and non-env settings path with
	// known sentinel secrets and assert ZERO occurrences.
	sentinels := []string{
		"SENTINEL_LAUNCH_SECRET_9f8e7d6c",
		"SENTINEL_ROUTER_TOKEN_1a2b3c4d",
		"SENTINEL_UPSTREAM_KEY_5e6f7a8b",
	}
	ov := t.TempDir()
	cwd := t.TempDir()
	sdir := t.TempDir()

	// 1. Settings JSON: secret may appear ONLY in env.ANTHROPIC_AUTH_TOKEN, nowhere else.
	obj, err := RenderSettings(SettingsOptions{
		Overlay: ov, Name: "cell01", Island: "isl-123456",
		Port: 12345, Secret: sentinels[0], Sandbox: true, Cwd: cwd,
		Mesh: true, AutoAllowMessages: true, SenderDir: sdir,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, kv := range obj {
		if kv.K == "env" {
			continue
		}
		rendered := cli.DumpsPy(kv.V, 0)
		for _, sec := range sentinels {
			if strings.Contains(rendered, sec) {
				t.Fatalf("secret %s leaked into settings.%s", sec, kv.K)
			}
		}
	}

	// 2. WriteSettings error path (non-existent overlay parent).
	_, werr := WriteSettings(SettingsOptions{
		Overlay: filepath.Join(ov, "does", "not", "exist"),
		Name:    "cell01", Island: "isl-123456", Port: 12345, Secret: sentinels[0],
	})
	if werr == nil {
		t.Fatal("expected WriteSettings error on missing dir")
	}
	for _, sec := range sentinels {
		if strings.Contains(werr.Error(), sec) {
			t.Fatalf("secret %s leaked into WriteSettings error: %v", sec, werr)
		}
	}

	// 3. Hooks never echo secrets from malformed stdin or env.
	env := []string{
		"ANTHROPIC_AUTH_TOKEN=" + sentinels[0],
		"A4SX_ROUTER_TOKEN=" + sentinels[1],
		"ANTHROPIC_API_KEY=" + sentinels[2],
	}
	out1, _ := LaunchHook(HookWriteAsk, []string{cwd, "reason", cli.Home()}, strings.NewReader("{bad "+sentinels[0]), env)
	out2, _ := LaunchHookWithWait(HookSenderNotice, []string{sdir}, strings.NewReader(`{"tool_response":{"msg_id":"`+sentinels[1]+`"}}`), env, 0)
	out3, _ := LaunchHook(HookInfoNotice, []string{sdir}, strings.NewReader(sentinels[2]), env)
	for i, out := range []string{out1, out2, out3} {
		for _, sec := range sentinels {
			if strings.Contains(out, sec) {
				t.Fatalf("secret %s leaked into hook[%d] output: %q", sec, i, out)
			}
		}
	}
}

func TestGoInstallProtectedPathsSymlinkAliasesAndAdversarial(t *testing.T) {
	renderDoc := func(t *testing.T, exe string) (deny, denyWrite, denyRead []string) {
		t.Helper()
		tmp := t.TempDir()
		ov, cwd := filepath.Join(tmp, "ov"), filepath.Join(tmp, "proj")
		_ = os.MkdirAll(ov, 0o700)
		_ = os.MkdirAll(cwd, 0o700)
		obj, err := RenderSettings(SettingsOptions{
			Overlay: ov, Name: "cell01", Island: "isl-123456",
			Port: 43210, Secret: "sec", Sandbox: true, Cwd: cwd, Mesh: true, ExePath: exe,
		})
		if err != nil {
			t.Fatalf("RenderSettings(%q): %v", exe, err)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(FormatSettingsJSON(obj)), &doc); err != nil {
			t.Fatal(err)
		}
		toStrs := func(v any) []string {
			arr, _ := v.([]any)
			out := make([]string, len(arr))
			for i, x := range arr {
				out[i], _ = x.(string)
			}
			return out
		}
		deny = toStrs(doc["permissions"].(map[string]any)["deny"])
		fs := doc["sandbox"].(map[string]any)["filesystem"].(map[string]any)
		denyWrite = toStrs(fs["denyWrite"])
		denyRead = toStrs(fs["denyRead"])
		return deny, denyWrite, denyRead
	}

	assertProtectedFile := func(t *testing.T, p string, goFiles, deny, denyWrite, denyRead []string) {
		t.Helper()
		if !slices.Contains(goFiles, p) {
			t.Fatalf("GoInstallProtectedPaths missing file %q in %v", p, goFiles)
		}
		for _, f := range PathForms(p) {
			if !slices.Contains(deny, "Edit(/"+f+")") {
				t.Fatalf("missing Edit file deny for %q (form %q)", p, f)
			}
			if !slices.Contains(denyWrite, f) {
				t.Fatalf("missing denyWrite file entry for %q (form %q)", p, f)
			}
			if slices.Contains(denyRead, f) || slices.Contains(deny, "Read(/"+f+")") {
				t.Fatalf("Go install file %q must remain readable (not in Read/denyRead)", p)
			}
		}
	}

	assertProtectedDir := func(t *testing.T, d string, goDirs, deny, denyWrite, denyRead []string) {
		t.Helper()
		if !slices.Contains(goDirs, d) {
			t.Fatalf("GoInstallProtectedPaths missing dir %q in %v", d, goDirs)
		}
		for _, f := range PathForms(d) {
			if !slices.Contains(deny, "Edit(/"+f+")") || !slices.Contains(deny, "Edit(/"+f+"/**)") {
				t.Fatalf("missing Edit dir deny for %q (form %q)", d, f)
			}
			if !slices.Contains(denyWrite, f) {
				t.Fatalf("missing denyWrite dir entry for %q (form %q)", d, f)
			}
			if slices.Contains(denyRead, f) || slices.Contains(deny, "Read(/"+f+")") || slices.Contains(deny, "Read(/"+f+"/**)") {
				t.Fatalf("Go install dir %q must remain readable (not in Read/denyRead)", d)
			}
		}
	}

	assertSiblingWritable := func(t *testing.T, dir, sibling string, goDirs, deny, denyWrite []string) {
		t.Helper()
		if slices.Contains(goDirs, dir) {
			t.Fatalf("shared/non-install dir %q must NOT be in GoInstallProtectedPaths dirs", dir)
		}
		for _, df := range PathForms(dir) {
			if slices.Contains(deny, "Edit(/"+df+")") || slices.Contains(deny, "Edit(/"+df+"/**)") {
				t.Fatalf("shared/non-install dir %q must NOT be blanket-denied in Edit rules (form %q)", dir, df)
			}
			if slices.Contains(denyWrite, df) {
				t.Fatalf("shared/non-install dir %q must NOT be blanket-denied in sandbox.filesystem.denyWrite (form %q)", dir, df)
			}
		}
		for _, sf := range PathForms(sibling) {
			if slices.Contains(deny, "Edit(/"+sf+")") {
				t.Fatalf("sibling file %q must NOT be refused by Edit rules (form %q)", sibling, sf)
			}
			for _, rule := range deny {
				if strings.HasPrefix(rule, "Edit(/") && strings.HasSuffix(rule, "/**)") {
					prefix := strings.TrimSuffix(strings.TrimPrefix(rule, "Edit(/"), "/**)")
					if strings.HasPrefix(sf, strings.TrimRight(prefix, "/")+"/") {
						t.Fatalf("sibling file %q (form %q) unexpectedly covered by dir rule %q", sibling, sf, rule)
					}
				}
			}
			for _, dw := range denyWrite {
				if sf == dw || strings.HasPrefix(sf, strings.TrimRight(dw, "/")+"/") {
					t.Fatalf("sibling file %q (form %q) unexpectedly covered by sandbox.filesystem.denyWrite entry %q", sibling, sf, dw)
				}
			}
		}
	}

	assertNoRootOrEmpty := func(t *testing.T, goDirs, goFiles, deny, denyWrite []string) {
		t.Helper()
		for _, bad := range []string{"", "/", `C:\`, `c:\`} {
			if slices.Contains(goDirs, bad) {
				t.Fatalf("GoInstallProtectedPaths must never emit dir %q", bad)
			}
		}
		if slices.Contains(goFiles, "") {
			t.Fatalf("GoInstallProtectedPaths must never emit empty file")
		}
		for _, bad := range []string{"Edit(/)", "Edit(//)", "Edit(//**)", "Edit(///**)"} {
			if slices.Contains(deny, bad) {
				t.Fatalf("permissions.deny must never emit %q", bad)
			}
		}
		for _, bad := range []string{"", "/"} {
			if slices.Contains(denyWrite, bad) {
				t.Fatalf("sandbox.filesystem.denyWrite must never emit %q", bad)
			}
		}
	}

	mkSymlinkOrSkip := func(t *testing.T, target, link string) {
		t.Helper()
		if err := os.Symlink(target, link); err != nil {
			if cli.Win() {
				t.Skipf("os.Symlink unavailable on Windows without privilege: %v", err)
			}
			t.Fatalf("os.Symlink(%q, %q): %v", target, link, err)
		}
	}

	// 1. Symlinked ancestor directory (mirrors macOS /var -> /private/var):
	// both alias and resolved exe + both alias and resolved install dir must be protected.
	t.Run("symlinked_ancestor_dir", func(t *testing.T) {
		root := realPath(t.TempDir())
		realBase := filepath.Join(root, "real-root")
		realNative := filepath.Join(realBase, "Programs", "a4sx", "native")
		if err := os.MkdirAll(realNative, 0o700); err != nil {
			t.Fatal(err)
		}
		realExe := filepath.Join(realNative, "a4sx")
		if err := os.WriteFile(realExe, []byte("bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		aliasBase := filepath.Join(root, "alias-root")
		mkTestDirLink(t, realBase, aliasBase)

		aliasDir := filepath.Join(aliasBase, "Programs", "a4sx", "native")
		aliasExe := filepath.Join(aliasDir, "a4sx")

		goDirs, goFiles := GoInstallProtectedPaths(aliasExe)
		deny, denyWrite, denyRead := renderDoc(t, aliasExe)
		assertProtectedFile(t, aliasExe, goFiles, deny, denyWrite, denyRead)
		assertProtectedFile(t, realExe, goFiles, deny, denyWrite, denyRead)
		assertProtectedDir(t, aliasDir, goDirs, deny, denyWrite, denyRead)
		assertProtectedDir(t, realNative, goDirs, deny, denyWrite, denyRead)
		assertNoRootOrEmpty(t, goDirs, goFiles, deny, denyWrite)
	})

	// 2. File symlinks in ~/bin, home folder (~), and a project folder pointing to an install dir:
	// the link and real program are both protected, the install dir is protected, and the shared/user
	// folder is NOT blanket-denied so sibling files beside the link remain writable.
	t.Run("file_symlink_in_shared_dirs_leaves_siblings_writable", func(t *testing.T) {
		root := realPath(t.TempDir())
		fakeHome := filepath.Join(root, "home")
		homeBin := filepath.Join(fakeHome, "bin")
		projDir := filepath.Join(root, "proj")
		realApp := filepath.Join(root, "install", "a4sx", "app")
		for _, d := range []string{fakeHome, homeBin, projDir, realApp} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("HOME", fakeHome)
		if cli.Win() {
			t.Setenv("USERPROFILE", fakeHome)
		}
		realExe := filepath.Join(realApp, "a4sx")
		if err := os.WriteFile(realExe, []byte("bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			name        string
			dir         string
			siblingName string
		}{
			{"home_bin", homeBin, "other-tool"},
			{"home_dir", fakeHome, "notes.txt"},
			{"project_dir", projDir, "main.go"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				linkExe := filepath.Join(tc.dir, "a4sx")
				sibling := filepath.Join(tc.dir, tc.siblingName)
				if err := os.WriteFile(sibling, []byte("ok"), 0o600); err != nil {
					t.Fatal(err)
				}
				mkSymlinkOrSkip(t, realExe, linkExe)

				goDirs, goFiles := GoInstallProtectedPaths(linkExe)
				deny, denyWrite, denyRead := renderDoc(t, linkExe)
				assertProtectedFile(t, linkExe, goFiles, deny, denyWrite, denyRead)
				assertProtectedFile(t, realExe, goFiles, deny, denyWrite, denyRead)
				assertProtectedDir(t, realApp, goDirs, deny, denyWrite, denyRead)
				assertSiblingWritable(t, tc.dir, sibling, goDirs, deny, denyWrite)
				assertNoRootOrEmpty(t, goDirs, goFiles, deny, denyWrite)
			})
		}
	})

	// 2b. Chained symlinks (link1 -> link2 -> link3 -> realExe):
	// every intermediate hop plus the start link and real target must be protected,
	// while siblings in non-install folders remain writable.
	t.Run("chained_symlinks_protect_all_hops", func(t *testing.T) {
		root := realPath(t.TempDir())
		dir1 := filepath.Join(root, "user-bin")
		dir2 := filepath.Join(root, "mid-links")
		dir3 := filepath.Join(root, "rel-links")
		realApp := filepath.Join(root, "install", "a4sx", "app")
		for _, d := range []string{dir1, dir2, dir3, realApp} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		realExe := filepath.Join(realApp, "a4sx")
		if err := os.WriteFile(realExe, []byte("bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		link3 := filepath.Join(dir3, "a4sx-rel")
		link2 := filepath.Join(dir2, "a4sx-mid")
		link1 := filepath.Join(dir1, "a4sx")
		mkSymlinkOrSkip(t, filepath.Join("..", "install", "a4sx", "app", "a4sx"), link3)
		mkSymlinkOrSkip(t, link3, link2)
		mkSymlinkOrSkip(t, filepath.Join("..", "mid-links", "a4sx-mid"), link1)

		sib1 := filepath.Join(dir1, "sibling1")
		sib2 := filepath.Join(dir2, "sibling2")
		sib3 := filepath.Join(dir3, "sibling3")
		for _, s := range []string{sib1, sib2, sib3} {
			if err := os.WriteFile(s, []byte("ok"), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		goDirs, goFiles := GoInstallProtectedPaths(link1)
		deny, denyWrite, denyRead := renderDoc(t, link1)
		assertProtectedFile(t, link1, goFiles, deny, denyWrite, denyRead)
		assertProtectedFile(t, link2, goFiles, deny, denyWrite, denyRead)
		assertProtectedFile(t, link3, goFiles, deny, denyWrite, denyRead)
		assertProtectedFile(t, realExe, goFiles, deny, denyWrite, denyRead)
		assertProtectedDir(t, realApp, goDirs, deny, denyWrite, denyRead)
		assertSiblingWritable(t, dir1, sib1, goDirs, deny, denyWrite)
		assertSiblingWritable(t, dir2, sib2, goDirs, deny, denyWrite)
		assertSiblingWritable(t, dir3, sib3, goDirs, deny, denyWrite)
		assertNoRootOrEmpty(t, goDirs, goFiles, deny, denyWrite)
	})

	// 3. Symlinked bin dir pointing directly to install dir.
	t.Run("symlinked_bin_dir", func(t *testing.T) {
		root := realPath(t.TempDir())
		realApp := filepath.Join(root, "real", "a4sx", "app")
		if err := os.MkdirAll(realApp, 0o700); err != nil {
			t.Fatal(err)
		}
		realExe := filepath.Join(realApp, "a4sx")
		if err := os.WriteFile(realExe, []byte("bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(root, "current-bin")
		mkTestDirLink(t, realApp, linkDir)
		linkExe := filepath.Join(linkDir, "a4sx")

		goDirs, goFiles := GoInstallProtectedPaths(linkExe)
		deny, denyWrite, denyRead := renderDoc(t, linkExe)
		assertProtectedFile(t, linkExe, goFiles, deny, denyWrite, denyRead)
		assertProtectedFile(t, realExe, goFiles, deny, denyWrite, denyRead)
		assertProtectedDir(t, linkDir, goDirs, deny, denyWrite, denyRead)
		assertProtectedDir(t, realApp, goDirs, deny, denyWrite, denyRead)
		assertNoRootOrEmpty(t, goDirs, goFiles, deny, denyWrite)
	})

	// 4. Adversarial: missing exe under symlinked ancestor still protects both alias & resolved forms.
	t.Run("missing_exe_under_symlink_ancestor", func(t *testing.T) {
		root := realPath(t.TempDir())
		realBase := filepath.Join(root, "real-base")
		if err := os.MkdirAll(realBase, 0o700); err != nil {
			t.Fatal(err)
		}
		aliasBase := filepath.Join(root, "alias-base")
		mkTestDirLink(t, realBase, aliasBase)

		aliasDir := filepath.Join(aliasBase, "Programs", "a4sx", "native")
		aliasExe := filepath.Join(aliasDir, "a4sx")
		realDir := filepath.Join(realBase, "Programs", "a4sx", "native")
		realExe := filepath.Join(realDir, "a4sx")

		goDirs, goFiles := GoInstallProtectedPaths(aliasExe)
		deny, denyWrite, denyRead := renderDoc(t, aliasExe)
		assertProtectedFile(t, aliasExe, goFiles, deny, denyWrite, denyRead)
		assertProtectedFile(t, realExe, goFiles, deny, denyWrite, denyRead)
		assertProtectedDir(t, aliasDir, goDirs, deny, denyWrite, denyRead)
		assertProtectedDir(t, realDir, goDirs, deny, denyWrite, denyRead)
		assertNoRootOrEmpty(t, goDirs, goFiles, deny, denyWrite)
	})

	// 5. Adversarial: escaping symlink from install dir to outside folder protects both link & escaped target + folders.
	t.Run("escaping_symlink_and_dotdot_traversal", func(t *testing.T) {
		root := realPath(t.TempDir())
		appDir := filepath.Join(root, "a4sx", "app")
		outsideDir := filepath.Join(root, "outside")
		for _, d := range []string{appDir, outsideDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		outsideTarget := filepath.Join(outsideDir, "real-a4sx")
		if err := os.WriteFile(outsideTarget, []byte("bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		escLink := filepath.Join(appDir, "a4sx")
		mkSymlinkOrSkip(t, filepath.Join("..", "..", "outside", "real-a4sx"), escLink)

		// Pass an uncleaned traversal path (<app>/../app/a4sx) to verify cleaning + resolution.
		// The install dir <app> is protected, both the link and its target file are protected,
		// and sibling files in <outside> remain writable (non-install dir is not blanket-denied).
		outsideSibling := filepath.Join(outsideDir, "other.txt")
		if err := os.WriteFile(outsideSibling, []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}
		sep := string(os.PathSeparator)
		dirtyPath := appDir + sep + ".." + sep + "app" + sep + "a4sx"
		goDirs, goFiles := GoInstallProtectedPaths(dirtyPath)
		deny, denyWrite, denyRead := renderDoc(t, dirtyPath)
		assertProtectedFile(t, escLink, goFiles, deny, denyWrite, denyRead)
		assertProtectedFile(t, outsideTarget, goFiles, deny, denyWrite, denyRead)
		assertProtectedDir(t, appDir, goDirs, deny, denyWrite, denyRead)
		assertSiblingWritable(t, outsideDir, outsideSibling, goDirs, deny, denyWrite)
		assertNoRootOrEmpty(t, goDirs, goFiles, deny, denyWrite)
	})

	// 6. Homebrew-style symlink in a shared bin dir pointing to a Cellar bin dir:
	// protects both the symlink file and its Cellar target without blanket-denying the shared bin folder.
	t.Run("homebrew_style_symlink_files_both_protected", func(t *testing.T) {
		root := realPath(t.TempDir())
		brewBin := filepath.Join(root, "homebrew", "bin")
		cellarBin := filepath.Join(root, "homebrew", "Cellar", "a4sx", "1.0.0", "bin")
		for _, d := range []string{brewBin, cellarBin} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		targetExe := filepath.Join(cellarBin, "a4sx")
		if err := os.WriteFile(targetExe, []byte("bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		brewSibling := filepath.Join(brewBin, "other-formula")
		if err := os.WriteFile(brewSibling, []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}
		linkExe := filepath.Join(brewBin, "a4sx")
		mkSymlinkOrSkip(t, targetExe, linkExe)

		goDirs, goFiles := GoInstallProtectedPaths(linkExe)
		deny, denyWrite, denyRead := renderDoc(t, linkExe)
		assertProtectedFile(t, linkExe, goFiles, deny, denyWrite, denyRead)
		assertProtectedFile(t, targetExe, goFiles, deny, denyWrite, denyRead)
		assertSiblingWritable(t, brewBin, brewSibling, goDirs, deny, denyWrite)
		assertNoRootOrEmpty(t, goDirs, goFiles, deny, denyWrite)
	})

	// 6. Adversarial: symlink loop preserves denies without emitting root or empty entries.
	t.Run("symlink_loop_preserves_denies", func(t *testing.T) {
		root := realPath(t.TempDir())
		nativeDir := filepath.Join(root, "native")
		if err := os.MkdirAll(nativeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		loopExe := filepath.Join(nativeDir, "a4sx")
		mkSymlinkOrSkip(t, "a4sx", loopExe)

		goDirs, goFiles := GoInstallProtectedPaths(loopExe)
		deny, denyWrite, denyRead := renderDoc(t, loopExe)
		assertProtectedFile(t, loopExe, goFiles, deny, denyWrite, denyRead)
		assertProtectedDir(t, nativeDir, goDirs, deny, denyWrite, denyRead)
		assertNoRootOrEmpty(t, goDirs, goFiles, deny, denyWrite)
	})

	// 7. Adversarial: root-level exe never emits filesystem root in dirs or Edit(/) / Edit(//**).
	t.Run("root_level_exe_never_denies_root", func(t *testing.T) {
		rootExe := "/a4sx"
		if cli.Win() {
			rootExe = `C:\a4sx.exe`
		}
		goDirs, goFiles := GoInstallProtectedPaths(rootExe)
		deny, denyWrite, _ := renderDoc(t, rootExe)
		if !slices.Contains(goFiles, rootExe) {
			t.Fatalf("expected root-level exe %q in goFiles", rootExe)
		}
		assertNoRootOrEmpty(t, goDirs, goFiles, deny, denyWrite)
	})
}
