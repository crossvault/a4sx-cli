package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mcpplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

var partBPullHarnesses = []string{"cursor", "codex", "opencode", "chatgpt", "grok"}

type partBIsolatedEnv struct {
	root         string
	home         string
	xdgConfig    string
	xdgState     string
	xdgData      string
	xdgCache     string
	xdgRuntime   string
	codexHome    string
	grokHome     string
	appData      string
	localAppData string
	tmpDir       string
	env          []string
}

func newPartBIsolatedEnv(t *testing.T, withOverrides bool) partBIsolatedEnv {
	t.Helper()
	root := t.TempDir()
	e := partBIsolatedEnv{
		root:         root,
		home:         filepath.Join(root, "home"),
		xdgConfig:    filepath.Join(root, "xdg-config"),
		xdgState:     filepath.Join(root, "xdg-state"),
		xdgData:      filepath.Join(root, "xdg-data"),
		xdgCache:     filepath.Join(root, "xdg-cache"),
		xdgRuntime:   filepath.Join(root, "xdg-runtime"),
		codexHome:    filepath.Join(root, "codex-home"),
		grokHome:     filepath.Join(root, "grok-home"),
		appData:      filepath.Join(root, "appdata"),
		localAppData: filepath.Join(root, "localappdata"),
		tmpDir:       filepath.Join(root, "tmp"),
	}
	for _, d := range []string{
		e.home, e.xdgConfig, e.xdgState, e.xdgData, e.xdgCache, e.xdgRuntime,
		e.codexHome, e.grokHome, e.appData, e.localAppData, e.tmpDir,
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	vars := map[string]string{
		"HOME":            e.home,
		"USERPROFILE":     e.home,
		"XDG_STATE_HOME":  e.xdgState,
		"XDG_DATA_HOME":   e.xdgData,
		"XDG_CACHE_HOME":  e.xdgCache,
		"XDG_RUNTIME_DIR": e.xdgRuntime,
		"LOCALAPPDATA":    e.localAppData,
		"TMPDIR":          e.tmpDir,
		"TMP":             e.tmpDir,
		"TEMP":            e.tmpDir,
		"NO_COLOR":        "1",
	}
	if withOverrides {
		vars["XDG_CONFIG_HOME"] = e.xdgConfig
		vars["CODEX_HOME"] = e.codexHome
		vars["GROK_HOME"] = e.grokHome
		vars["APPDATA"] = e.appData
	}
	e.env = buildCleanEnv(vars)
	return e
}

func buildCleanEnv(overrides map[string]string) []string {
	out := make([]string, 0, len(overrides)+8)
	// Preserve minimal OS runtime essentials (PATH, Windows system dirs) without leaking user/a4sx env.
	for _, keep := range []string{"PATH", "SystemRoot", "SYSTEMROOT", "COMSPEC", "WINDIR", "PATHEXT"} {
		if v, ok := os.LookupEnv(keep); ok && v != "" {
			out = append(out, keep+"="+v)
		}
	}
	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+overrides[k])
	}
	return out
}

func buildRealA4SXBinary(t *testing.T) string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH")
	}
	outBin := filepath.Join(t.TempDir(), "a4sx")
	if runtime.GOOS == "windows" {
		outBin += ".exe"
	}
	cmd := exec.Command(goBin, "build", "-o", outBin, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build -o %s .: %v\n%s", outBin, err, out)
	}
	return outBin
}

func runCompiledA4SX(t *testing.T, bin string, env []string, args ...string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("a4sx %v timed out: %v\nstdout=%q\nstderr=%q", args, ctx.Err(), stdout.String(), stderr.String())
	}
	if err == nil {
		return 0, stdout.String(), stderr.String()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), stdout.String(), stderr.String()
	}
	t.Fatalf("a4sx %v failed to execute: %v\nstdout=%q\nstderr=%q", args, err, stdout.String(), stderr.String())
	return -1, "", ""
}

func expectedPartBConfigPath(e partBIsolatedEnv, harness string, withOverrides bool) string {
	switch harness {
	case "cursor":
		return filepath.Join(e.home, ".cursor", "mcp.json")
	case "codex":
		if withOverrides {
			return filepath.Join(e.codexHome, "config.toml")
		}
		return filepath.Join(e.home, ".codex", "config.toml")
	case "opencode":
		if withOverrides {
			return filepath.Join(e.xdgConfig, "opencode", "opencode.json")
		}
		return filepath.Join(e.home, ".config", "opencode", "opencode.json")
	case "chatgpt":
		switch runtime.GOOS {
		case "windows":
			if withOverrides {
				return filepath.Join(e.codexHome, "config.toml")
			}
			return filepath.Join(e.home, ".codex", "config.toml")
		case "darwin":
			return filepath.Join(e.home, "Library", "Application Support", "com.openai.chat", "mcp.json")
		default:
			if withOverrides {
				return filepath.Join(e.xdgConfig, "chatgpt", "mcp.json")
			}
			return filepath.Join(e.home, ".config", "chatgpt", "mcp.json")
		}
	case "grok":
		if withOverrides {
			return filepath.Join(e.grokHome, "config.toml")
		}
		return filepath.Join(e.home, ".grok", "config.toml")
	default:
		panic("unexpected harness: " + harness)
	}
}

func seedUnrelatedHarnessConfig(t *testing.T, harness, cfgPath string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(cfgPath), err)
	}
	var content string
	switch harness {
	case "cursor":
		content = "{\n  \"mcpServers\": {\n    \"unrelated-mcp\": {\n      \"command\": \"/usr/local/bin/unrelated-mcp\",\n      \"args\": [\"--mode\", \"readonly\"]\n    }\n  },\n  \"userTheme\": \"solarized\"\n}\n"
	case "codex", "grok":
		content = "model = \"gpt-5\"\n\n[mcp_servers.unrelated-mcp]\ncommand = \"/usr/local/bin/unrelated-mcp\"\nargs = [\"--mode\", \"readonly\"]\n"
	case "opencode":
		content = "{\n  \"$schema\": \"https://opencode.ai/config.json\",\n  \"mcp\": {\n    \"unrelated-mcp\": {\n      \"type\": \"local\",\n      \"command\": [\"/usr/local/bin/unrelated-mcp\", \"--mode\", \"readonly\"],\n      \"enabled\": true\n    }\n  }\n}\n"
	case "chatgpt":
		if runtime.GOOS == "windows" {
			content = "model = \"gpt-5\"\n\n[mcp_servers.unrelated-mcp]\ncommand = \"/usr/local/bin/unrelated-mcp\"\nargs = [\"--mode\", \"readonly\"]\n"
		} else {
			content = "{\n  \"mcpServers\": {\n    \"unrelated-mcp\": {\n      \"command\": \"/usr/local/bin/unrelated-mcp\",\n      \"args\": [\"--mode\", \"readonly\"]\n    }\n  }\n}\n"
		}
	default:
		t.Fatalf("unexpected harness %q", harness)
	}
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write seed config %s: %v", cfgPath, err)
	}
}

func assertInstalledHarnessConfig(t *testing.T, harness, raw, wantBin string, expectSeed bool) (cmdPath string, cmdArgs []string) {
	t.Helper()
	effHarness := harness
	if harness == "chatgpt" && runtime.GOOS == "windows" {
		effHarness = "codex"
	}
	wantArgs := []string{"mcp-plugin", "mcp", "--harness", effHarness}
	switch effHarness {
	case "cursor", "chatgpt":
		var doc map[string]any
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatalf("%s: invalid JSON after install: %v\n%s", harness, err, raw)
		}
		if expectSeed && harness == "cursor" && doc["userTheme"] != "solarized" {
			t.Fatalf("cursor: top-level userTheme lost: %s", raw)
		}
		servers, ok := doc["mcpServers"].(map[string]any)
		if !ok {
			t.Fatalf("%s: missing mcpServers object: %s", harness, raw)
		}
		if expectSeed {
			unrel, ok := servers["unrelated-mcp"].(map[string]any)
			if !ok || unrel["command"] != "/usr/local/bin/unrelated-mcp" {
				t.Fatalf("%s: unrelated-mcp entry corrupted/missing: %v", harness, servers["unrelated-mcp"])
			}
		}
		a4sxEntry, ok := servers["a4sx_mesh"].(map[string]any)
		if !ok {
			t.Fatalf("%s: missing a4sx_mesh entry: %s", harness, raw)
		}
		if _, hasEnv := a4sxEntry["env"]; hasEnv {
			t.Fatalf("%s: a4sx_mesh entry must not contain env/secrets: %s", harness, raw)
		}
		if _, hasURL := a4sxEntry["url"]; hasURL {
			t.Fatalf("%s: a4sx_mesh entry must not contain url: %s", harness, raw)
		}
		cmdPath, _ = a4sxEntry["command"].(string)
		cmdArgs = toStringSlice(t, a4sxEntry["args"])
	case "opencode":
		var doc map[string]any
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatalf("opencode: invalid JSON after install: %v\n%s", err, raw)
		}
		if expectSeed && doc["$schema"] != "https://opencode.ai/config.json" {
			t.Fatalf("opencode: top-level $schema lost: %s", raw)
		}
		mcpMap, ok := doc["mcp"].(map[string]any)
		if !ok {
			t.Fatalf("opencode: missing mcp object: %s", raw)
		}
		if expectSeed {
			unrel, ok := mcpMap["unrelated-mcp"].(map[string]any)
			if !ok || unrel["type"] != "local" {
				t.Fatalf("opencode: unrelated-mcp entry corrupted/missing: %v", mcpMap["unrelated-mcp"])
			}
		}
		a4sxEntry, ok := mcpMap["a4sx-mesh"].(map[string]any)
		if !ok {
			t.Fatalf("opencode: missing a4sx-mesh entry: %s", raw)
		}
		if a4sxEntry["type"] != "local" || a4sxEntry["enabled"] != true {
			t.Fatalf("opencode: unexpected a4sx-mesh fields: %v", a4sxEntry)
		}
		if _, hasEnv := a4sxEntry["environment"]; hasEnv {
			t.Fatalf("opencode: a4sx-mesh must not contain environment/secrets: %s", raw)
		}
		fullCmd := toStringSlice(t, a4sxEntry["command"])
		if len(fullCmd) < 1 {
			t.Fatalf("opencode: empty command slice: %s", raw)
		}
		cmdPath = fullCmd[0]
		cmdArgs = fullCmd[1:]
	case "codex", "grok":
		if expectSeed {
			if !strings.Contains(raw, `model = "gpt-5"`) {
				t.Fatalf("%s: top-level model lost: %s", harness, raw)
			}
			if !strings.Contains(raw, "[mcp_servers.unrelated-mcp]") || !strings.Contains(raw, `command = "/usr/local/bin/unrelated-mcp"`) {
				t.Fatalf("%s: unrelated-mcp section lost: %s", harness, raw)
			}
		}
		hdrCount := strings.Count(raw, "[mcp_servers.a4sx-mesh]") + strings.Count(raw, `[mcp_servers."a4sx-mesh"]`)
		if hdrCount != 1 {
			t.Fatalf("%s: expected exactly 1 a4sx-mesh TOML section, got %d:\n%s", harness, hdrCount, raw)
		}
		wantCmdLine := fmt.Sprintf("command = %s", strconv.Quote(wantBin))
		if !strings.Contains(raw, wantCmdLine) {
			t.Fatalf("%s: expected %q in config.toml:\n%s", harness, wantCmdLine, raw)
		}
		wantArgsLine := fmt.Sprintf(`args = ["mcp-plugin", "mcp", "--harness", %q]`, effHarness)
		if !strings.Contains(raw, wantArgsLine) {
			t.Fatalf("%s: expected %q in config.toml:\n%s", harness, wantArgsLine, raw)
		}
		cmdPath = wantBin
		cmdArgs = wantArgs
	default:
		t.Fatalf("unexpected harness %q", harness)
	}
	if cmdPath != wantBin {
		t.Fatalf("%s: installed command=%q, want %q", harness, cmdPath, wantBin)
	}
	if strings.Join(cmdArgs, " ") != strings.Join(wantArgs, " ") {
		t.Fatalf("%s: installed args=%v, want %v", harness, cmdArgs, wantArgs)
	}
	return cmdPath, cmdArgs
}

func assertUninstalledHarnessConfig(t *testing.T, harness, raw string, expectSeed bool) {
	t.Helper()
	effHarness := harness
	if harness == "chatgpt" && runtime.GOOS == "windows" {
		effHarness = "codex"
	}
	switch effHarness {
	case "cursor", "chatgpt":
		var doc map[string]any
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatalf("%s: invalid JSON after uninstall: %v\n%s", harness, err, raw)
		}
		if expectSeed && harness == "cursor" && doc["userTheme"] != "solarized" {
			t.Fatalf("cursor: top-level userTheme lost after uninstall: %s", raw)
		}
		servers, _ := doc["mcpServers"].(map[string]any)
		if servers != nil {
			if _, exists := servers["a4sx_mesh"]; exists {
				t.Fatalf("%s: a4sx_mesh still present after uninstall: %s", harness, raw)
			}
		}
		if expectSeed {
			if servers == nil {
				t.Fatalf("%s: missing mcpServers after uninstall: %s", harness, raw)
			}
			unrel, ok := servers["unrelated-mcp"].(map[string]any)
			if !ok || unrel["command"] != "/usr/local/bin/unrelated-mcp" {
				t.Fatalf("%s: unrelated-mcp lost after uninstall: %s", harness, raw)
			}
		}
	case "opencode":
		var doc map[string]any
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatalf("opencode: invalid JSON after uninstall: %v\n%s", err, raw)
		}
		if expectSeed && doc["$schema"] != "https://opencode.ai/config.json" {
			t.Fatalf("opencode: top-level $schema lost after uninstall: %s", raw)
		}
		mcpMap, _ := doc["mcp"].(map[string]any)
		if mcpMap != nil {
			if _, exists := mcpMap["a4sx-mesh"]; exists {
				t.Fatalf("opencode: a4sx-mesh still present after uninstall: %s", raw)
			}
		}
		if expectSeed {
			if mcpMap == nil {
				t.Fatalf("opencode: missing mcp after uninstall: %s", raw)
			}
			unrel, ok := mcpMap["unrelated-mcp"].(map[string]any)
			if !ok || unrel["type"] != "local" {
				t.Fatalf("opencode: unrelated-mcp lost after uninstall: %s", raw)
			}
		}
	case "codex", "grok":
		if strings.Contains(raw, "a4sx-mesh") || strings.Contains(raw, "mcp-plugin") {
			t.Fatalf("%s: a4sx-mesh still present after uninstall:\n%s", harness, raw)
		}
		if expectSeed {
			if !strings.Contains(raw, `model = "gpt-5"`) || !strings.Contains(raw, "[mcp_servers.unrelated-mcp]") || !strings.Contains(raw, `command = "/usr/local/bin/unrelated-mcp"`) {
				t.Fatalf("%s: unrelated-mcp or model lost after uninstall:\n%s", harness, raw)
			}
		}
	}
}

func toStringSlice(t *testing.T, v any) []string {
	t.Helper()
	arr, ok := v.([]any)
	if !ok {
		t.Fatalf("expected JSON array, got %T (%v)", v, v)
	}
	out := make([]string, len(arr))
	for i, item := range arr {
		s, ok := item.(string)
		if !ok {
			t.Fatalf("expected string element at %d, got %T (%v)", i, item, item)
		}
		out[i] = s
	}
	return out
}

func runStdioMCPHandshake(t *testing.T, bin string, args []string, env []string, extraReqs ...string) []map[string]any {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = env
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s %v: %v", bin, args, err)
	}

	reqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"e2e-test","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
	}
	reqs = append(reqs, extraReqs...)

	wantRespCount := 2 + len(extraReqs)
	writeErrCh := make(chan error, 1)
	go func() {
		for _, line := range reqs {
			if _, werr := io.WriteString(stdin, line+"\n"); werr != nil {
				writeErrCh <- werr
				return
			}
		}
		writeErrCh <- stdin.Close()
	}()

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	if werr := <-writeErrCh; werr != nil {
		_ = cmd.Process.Kill()
		<-waitCh
		t.Fatalf("stdin write/close failed: %v (stderr=%q)", werr, stderr.String())
	}

	select {
	case err := <-waitCh:
		if err != nil {
			t.Fatalf("%s %v exited with error after stdin EOF: %v (stderr=%q)", bin, args, err, stderr.String())
		}
	case <-time.After(2 * time.Second):
		_ = cmd.Process.Kill()
		<-waitCh
		t.Fatalf("%s %v hung >2s after stdin EOF (stderr=%q)", bin, args, stderr.String())
	}

	scanner := bufio.NewScanner(&stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	var resps []map[string]any
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var msg map[string]any
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.UseNumber()
		if err := dec.Decode(&msg); err != nil {
			t.Fatalf("decode MCP stdout line %q: %v (stderr=%q)", string(line), err, stderr.String())
		}
		resps = append(resps, msg)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan MCP stdout: %v (stderr=%q)", err, stderr.String())
	}
	if len(resps) != wantRespCount {
		t.Fatalf("got %d JSON-RPC responses, want %d: %v (stderr=%q)", len(resps), wantRespCount, resps, stderr.String())
	}
	return resps
}

func assertMCPHandshakeResponses(t *testing.T, harness string, resps []map[string]any) {
	t.Helper()
	// Verify id: 1 initialize response.
	r1 := resps[0]
	if r1["jsonrpc"] != "2.0" || fmt.Sprint(r1["id"]) != "1" {
		t.Fatalf("%s: unexpected initialize envelope: %v", harness, r1)
	}
	if _, hasErr := r1["error"]; hasErr {
		t.Fatalf("%s: initialize returned error: %v", harness, r1)
	}
	res1, ok := r1["result"].(map[string]any)
	if !ok {
		t.Fatalf("%s: initialize missing result object: %v", harness, r1)
	}
	if res1["protocolVersion"] != "2024-11-05" {
		t.Fatalf("%s: initialize protocolVersion=%v, want 2024-11-05", harness, res1["protocolVersion"])
	}
	srvInfo, ok := res1["serverInfo"].(map[string]any)
	if !ok || srvInfo["name"] != "a4sx-mesh" {
		t.Fatalf("%s: unexpected serverInfo: %v", harness, res1["serverInfo"])
	}
	caps, ok := res1["capabilities"].(map[string]any)
	if !ok || caps["tools"] == nil {
		t.Fatalf("%s: missing capabilities.tools: %v", harness, res1["capabilities"])
	}

	// Verify id: 2 tools/list response.
	r2 := resps[1]
	if r2["jsonrpc"] != "2.0" || fmt.Sprint(r2["id"]) != "2" {
		t.Fatalf("%s: unexpected tools/list envelope: %v", harness, r2)
	}
	if _, hasErr := r2["error"]; hasErr {
		t.Fatalf("%s: tools/list returned error: %v", harness, r2)
	}
	res2, ok := r2["result"].(map[string]any)
	if !ok {
		t.Fatalf("%s: tools/list missing result object: %v", harness, r2)
	}
	rawTools, ok := res2["tools"].([]any)
	if !ok {
		t.Fatalf("%s: tools/list missing tools array: %v", harness, res2)
	}
	gotNames := map[string]bool{}
	for _, item := range rawTools {
		m, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("%s: non-object tool entry: %v", harness, item)
		}
		name, _ := m["name"].(string)
		if name == "" {
			t.Fatalf("%s: empty tool name: %v", harness, m)
		}
		if _, ok := m["inputSchema"].(map[string]any); !ok {
			t.Fatalf("%s: tool %s missing inputSchema: %v", harness, name, m)
		}
		gotNames[name] = true
	}
	wantTools := []string{
		"a4sx_mesh_status",
		"a4sx_mesh_list_peers",
		"a4sx_mesh_send_message",
		"a4sx_mesh_read_inbox",
		"a4sx_mesh_read_message",
	}
	for _, wt := range wantTools {
		if !gotNames[wt] {
			t.Fatalf("%s: tools/list missing %q (got %v)", harness, wt, gotNames)
		}
	}
	if len(gotNames) != len(wantTools) {
		t.Fatalf("%s: tools/list returned %d tools (%v), want exact 5 (%v)", harness, len(gotNames), gotNames, wantTools)
	}
}

func TestPartBCompiledBinaryE2E(t *testing.T) {
	a4sxBin := buildRealA4SXBinary(t)

	t.Run("PluginInstallStatusIdempotentUninstall", func(t *testing.T) {
		for _, harness := range partBPullHarnesses {
			t.Run(harness, func(t *testing.T) {
				iso := newPartBIsolatedEnv(t, true)
				cfgPath := expectedPartBConfigPath(iso, harness, true)
				seedUnrelatedHarnessConfig(t, harness, cfgPath)

				// 1. Install
				rc, out, errOut := runCompiledA4SX(t, a4sxBin, iso.env, "plugin", "install", harness)
				if rc != 0 {
					t.Fatalf("install %s rc=%d out=%q err=%q", harness, rc, out, errOut)
				}
				if !strings.Contains(out, harness) {
					t.Fatalf("install %s stdout missing harness name: %q", harness, out)
				}
				raw1, err := os.ReadFile(cfgPath)
				if err != nil {
					t.Fatalf("read installed config %s: %v", cfgPath, err)
				}
				installedCmd, installedArgs := assertInstalledHarnessConfig(t, harness, string(raw1), a4sxBin, true)

				// 2. Status (text & JSON)
				rc, out, errOut = runCompiledA4SX(t, a4sxBin, iso.env, "plugin", "status", harness)
				if rc != 0 || !strings.Contains(out, "installed: true") {
					t.Fatalf("status %s rc=%d out=%q err=%q", harness, rc, out, errOut)
				}
				rc, out, errOut = runCompiledA4SX(t, a4sxBin, iso.env, "plugin", "status", "--json", harness)
				if rc != 0 {
					t.Fatalf("status --json %s rc=%d out=%q err=%q", harness, rc, out, errOut)
				}
				var st mcpplugin.Status
				if err := json.Unmarshal([]byte(out), &st); err != nil {
					t.Fatalf("decode status JSON %s: %v (%q)", harness, err, out)
				}
				if !st.EntryPresent || !st.ArgsValid || !st.ZeroSecretsOK || st.SymlinkDetected || st.Harness != harness || st.CommandPath != a4sxBin {
					t.Fatalf("status JSON mismatch for %s: %+v", harness, st)
				}

				// 3. Idempotent re-install
				rc, out, errOut = runCompiledA4SX(t, a4sxBin, iso.env, "plugin", "install", harness)
				if rc != 0 {
					t.Fatalf("re-install %s rc=%d out=%q err=%q", harness, rc, out, errOut)
				}
				if !strings.Contains(out, "already_installed") {
					t.Fatalf("re-install %s expected already_installed, got out=%q", harness, out)
				}
				raw2, err := os.ReadFile(cfgPath)
				if err != nil {
					t.Fatalf("read re-installed config %s: %v", cfgPath, err)
				}
				assertInstalledHarnessConfig(t, harness, string(raw2), a4sxBin, true)

				// Prove the exact command + args written to disk complete a real stdio MCP handshake.
				resps := runStdioMCPHandshake(t, installedCmd, installedArgs, iso.env)
				assertMCPHandshakeResponses(t, harness, resps)

				// 4. Uninstall
				rc, out, errOut = runCompiledA4SX(t, a4sxBin, iso.env, "plugin", "uninstall", harness)
				if rc != 0 {
					t.Fatalf("uninstall %s rc=%d out=%q err=%q", harness, rc, out, errOut)
				}
				raw3, err := os.ReadFile(cfgPath)
				if err != nil {
					t.Fatalf("read uninstalled config %s: %v", cfgPath, err)
				}
				assertUninstalledHarnessConfig(t, harness, string(raw3), true)

				// 5. Status reports not installed
				rc, out, errOut = runCompiledA4SX(t, a4sxBin, iso.env, "plugin", "status", harness)
				if rc != 1 || !strings.Contains(out, "installed: false") {
					t.Fatalf("status after uninstall %s expected rc=1 & installed: false, got rc=%d out=%q err=%q", harness, rc, out, errOut)
				}
			})
		}
	})

	t.Run("FreshInstallDefaultHomeFallback", func(t *testing.T) {
		for _, harness := range partBPullHarnesses {
			t.Run(harness, func(t *testing.T) {
				iso := newPartBIsolatedEnv(t, false)
				cfgPath := expectedPartBConfigPath(iso, harness, false)

				rc, out, errOut := runCompiledA4SX(t, a4sxBin, iso.env, "plugin", "install", harness)
				if rc != 0 {
					t.Fatalf("fresh install %s rc=%d out=%q err=%q", harness, rc, out, errOut)
				}
				raw, err := os.ReadFile(cfgPath)
				if err != nil {
					t.Fatalf("read fresh config %s: %v", cfgPath, err)
				}
				assertInstalledHarnessConfig(t, harness, string(raw), a4sxBin, false)

				rc, out, errOut = runCompiledA4SX(t, a4sxBin, iso.env, "plugin", "status", harness)
				if rc != 0 || !strings.Contains(out, "installed: true") {
					t.Fatalf("fresh status %s rc=%d out=%q err=%q", harness, rc, out, errOut)
				}

				rc, out, errOut = runCompiledA4SX(t, a4sxBin, iso.env, "plugin", "uninstall", harness)
				if rc != 0 {
					t.Fatalf("fresh uninstall %s rc=%d out=%q err=%q", harness, rc, out, errOut)
				}
				if rawAfter, err := os.ReadFile(cfgPath); err == nil {
					assertUninstalledHarnessConfig(t, harness, string(rawAfter), false)
				}
				rc, out, errOut = runCompiledA4SX(t, a4sxBin, iso.env, "plugin", "status", harness)
				if rc != 1 || !strings.Contains(out, "installed: false") {
					t.Fatalf("fresh status after uninstall %s rc=%d out=%q err=%q", harness, rc, out, errOut)
				}
			})
		}
	})

	t.Run("MCPStdioHandshakeAllFiveHarnesses", func(t *testing.T) {
		for _, harness := range partBPullHarnesses {
			t.Run(harness, func(t *testing.T) {
				iso := newPartBIsolatedEnv(t, true)
				statusReq := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"a4sx_mesh_status","arguments":{}}}`
				resps := runStdioMCPHandshake(t, a4sxBin, []string{"mcp-plugin", "mcp", "--harness", harness}, iso.env, statusReq)
				assertMCPHandshakeResponses(t, harness, resps)

				// Verify id: 3 unbound status call returns clean non-crashing JSON-RPC result.
				r3 := resps[2]
				if r3["jsonrpc"] != "2.0" || fmt.Sprint(r3["id"]) != "3" {
					t.Fatalf("%s: unexpected status tool envelope: %v", harness, r3)
				}
				if _, hasErr := r3["error"]; hasErr {
					t.Fatalf("%s: tools/call a4sx_mesh_status returned RPC error: %v", harness, r3)
				}
				res3, ok := r3["result"].(map[string]any)
				if !ok || res3["content"] == nil {
					t.Fatalf("%s: tools/call a4sx_mesh_status missing content: %v", harness, r3)
				}
			})
		}
	})

	t.Run("MCPStdioLivePullOnlyNoticeRoundTrip", func(t *testing.T) {
		procStart, err := pf.ProcStart(os.Getpid())
		if err != nil || procStart == "" {
			t.Skipf("pf.ProcStart unavailable: %v", err)
		}
		const (
			wantNotice = "[a4sx ipc-proxy notice] Sent to \u00abpeer-cell\u00bb. That cell only looks when its person asks it to."
			token      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
			iid        = "ins_PartBE2E0001"
		)
		var sawNotices bool
		var sawAuth bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/send" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			sawAuth = r.Header.Get("Authorization") == "Bearer "+token
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			sawNotices, _ = body["notices"].(bool)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     true,
				"msg_id": "01PARTBE2E.L1",
				"notice": map[string]any{
					"text":   wantNotice,
					"failed": false,
				},
			})
		}))
		defer srv.Close()

		_, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
		if err != nil {
			t.Fatalf("split loopback addr: %v", err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatalf("parse loopback port: %v", err)
		}

		iso := newPartBIsolatedEnv(t, true)
		attachDir := filepath.Join(iso.root, "attach")
		cellsDir := filepath.Join(attachDir, "cells")
		if err := os.MkdirAll(cellsDir, 0o700); err != nil {
			t.Fatalf("mkdir cells: %v", err)
		}
		cellState, err := json.Marshal(map[string]any{
			"instance_id": iid,
			"cell":        "grok-cell",
			"mesh_id":     "msh_0123456789abcdef",
			"harness":     "grok",
			"mcp_attach":  true,
			"port":        port,
			"pid":         os.Getpid(),
			"proc_start":  procStart,
			"token":       token,
		})
		if err != nil {
			t.Fatalf("marshal cell state: %v", err)
		}
		if err := os.WriteFile(filepath.Join(cellsDir, iid+".json"), cellState, 0o600); err != nil {
			t.Fatalf("write cell state: %v", err)
		}

		sendReq := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"a4sx_mesh_send_message","arguments":{"to":"peer-cell","text":"ping from compiled e2e"}}}`
		resps := runStdioMCPHandshake(t, a4sxBin, []string{"mcp-plugin", "mcp", "--harness", "grok", "--attach-dir", attachDir, "--cell", iid}, iso.env, sendReq)
		assertMCPHandshakeResponses(t, "grok", resps)
		if !sawAuth {
			t.Fatal("compiled a4sx mcp-plugin did not send expected Bearer token to loopback attach endpoint")
		}
		if !sawNotices {
			t.Fatal("compiled a4sx mcp-plugin did not pass notices:true to /v1/send")
		}
		res3, ok := resps[2]["result"].(map[string]any)
		if !ok || res3["isError"] == true {
			t.Fatalf("unexpected send result: %v", resps[2])
		}
		content, _ := res3["content"].([]any)
		if len(content) == 0 {
			t.Fatalf("missing send content: %v", res3)
		}
		first, _ := content[0].(map[string]any)
		text, _ := first["text"].(string)
		var payload map[string]any
		if err := json.Unmarshal([]byte(text), &payload); err != nil {
			t.Fatalf("decode tool payload %q: %v", text, err)
		}
		notice, _ := payload["notice"].(map[string]any)
		if payload["ok"] != true || notice == nil || notice["failed"] != false || notice["text"] != wantNotice {
			t.Fatalf("unexpected pull-only notice payload: %v", payload)
		}
	})

	t.Run("PluginStatusAllOverview", func(t *testing.T) {
		iso := newPartBIsolatedEnv(t, true)

		// Bare `a4sx plugin status` stays 100% backward-compatible (exits 2 via ccplugin default).
		rc, out, _ := runCompiledA4SX(t, a4sxBin, iso.env, "plugin", "status")
		if rc != 2 || out != "" {
			t.Fatalf("bare plugin status expected rc=2 empty stdout, got rc=%d out=%q", rc, out)
		}

		// 0 harnesses installed: --all and --all --json exit 0 and remain read-only.
		rc, out, errOut := runCompiledA4SX(t, a4sxBin, iso.env, "plugin", "status", "--all", "--json")
		if rc != 0 || errOut != "" {
			t.Fatalf("plugin status --all --json (empty) rc=%d out=%q err=%q", rc, out, errOut)
		}
		var rep pluginStatusAllReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("decode status --all json: %v (%q)", err, out)
		}
		if len(rep.Harnesses) != 8 {
			t.Fatalf("expected 8 harnesses, got %d: %+v", len(rep.Harnesses), rep.Harnesses)
		}
		for _, h := range rep.Harnesses {
			if h.Installed {
				t.Fatalf("expected 0 installed harnesses in fresh isolated env, got %+v", h)
			}
		}

		rc, tableOut, errOut := runCompiledA4SX(t, a4sxBin, iso.env, "plugin", "status", "--all")
		if rc != 0 || errOut != "" {
			t.Fatalf("plugin status --all (empty) rc=%d out=%q err=%q", rc, tableOut, errOut)
		}
		if !strings.Contains(tableOut, "harness") || !strings.Contains(tableOut, "claude-code") || !strings.Contains(tableOut, "grok") {
			t.Fatalf("unexpected status --all table output:\n%s", tableOut)
		}

		// Install 3 harnesses (antigravity, cursor, codex) using the compiled binary, then re-check.
		for _, target := range []string{"antigravity", "cursor", "codex"} {
			rc, out, errOut = runCompiledA4SX(t, a4sxBin, iso.env, "plugin", "install", target)
			if rc != 0 {
				t.Fatalf("plugin install %s rc=%d out=%q err=%q", target, rc, out, errOut)
			}
		}

		rc, out, errOut = runCompiledA4SX(t, a4sxBin, iso.env, "plugin", "status", "--all", "--json")
		if rc != 0 || errOut != "" {
			t.Fatalf("plugin status --all --json (3 installed) rc=%d out=%q err=%q", rc, out, errOut)
		}
		var after pluginStatusAllReport
		if err := json.Unmarshal([]byte(out), &after); err != nil {
			t.Fatalf("decode status --all json after install: %v (%q)", err, out)
		}
		wantInstalled := map[string]bool{"antigravity": true, "cursor": true, "codex": true}
		// On Windows the ChatGPT app reads Codex's config.toml.
		wantInstalled["chatgpt"] = runtime.GOOS == "windows"
		for _, h := range after.Harnesses {
			if h.Installed != wantInstalled[h.Harness] {
				t.Fatalf("compiled status --all %s: installed=%t, want %t (cfg=%q)", h.Harness, h.Installed, wantInstalled[h.Harness], h.ConfigPath)
			}
		}
	})

	t.Run("PluginInstallHelpSideEffectFree", func(t *testing.T) {
		for _, harness := range partBPullHarnesses {
			t.Run(harness, func(t *testing.T) {
				iso := newPartBIsolatedEnv(t, true)
				for _, sub := range []string{"install", "status", "uninstall"} {
					rc, out, errOut := runCompiledA4SX(t, a4sxBin, iso.env, "plugin", sub, harness, "--help")
					if rc != 0 {
						t.Fatalf("plugin %s %s --help rc=%d out=%q err=%q", sub, harness, rc, out, errOut)
					}
					if !strings.HasPrefix(out, "usage: ") {
						t.Fatalf("plugin %s %s --help expected usage output, got %q", sub, harness, out)
					}
					if errOut != "" {
						t.Fatalf("plugin %s %s --help unexpected stderr: %q", sub, harness, errOut)
					}
				}
				// Verify zero files or nested subdirectories were created anywhere inside the isolated root.
				var created []string
				err := filepath.WalkDir(iso.root, func(p string, d fs.DirEntry, err error) error {
					if err != nil {
						return err
					}
					if p == iso.root {
						return nil
					}
					// Top-level pre-created isolated dirs are expected; anything inside them is a side effect.
					if filepath.Dir(p) == iso.root && d.IsDir() {
						return nil
					}
					created = append(created, p)
					return nil
				})
				if err != nil {
					t.Fatalf("walk isolated root: %v", err)
				}
				if len(created) > 0 {
					t.Fatalf("plugin --help for %s created unexpected side effects: %v", harness, created)
				}
			})
		}
	})
}
