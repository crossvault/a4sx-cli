package main

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func TestLaunchAndHookRegistered(t *testing.T) {
	if h, w, rest := lookup([]string{"launch", "--cell", "alpha"}); h == nil || w != "launch" || len(rest) != 2 {
		t.Fatalf("expected launch registered, got w=%q rest=%v", w, rest)
	}
	if h, w, rest := lookup([]string{"launch-hook", "info-notice", "/tmp/x"}); h == nil || w != "launch-hook" || len(rest) != 2 {
		t.Fatalf("expected launch-hook registered, got w=%q rest=%v", w, rest)
	}
	if !nothingFirst["launch-hook"] {
		t.Fatal("launch-hook MUST be in nothingFirst so hook stdout is never prefixed by migration output")
	}
	if nothingFirst["launch"] {
		t.Fatal("launch MUST NOT be in nothingFirst (must run config migration before launching)")
	}
}

func TestNothingFirstStartupMigration(t *testing.T) {
	testiso.Check(t, cli.Home(), cli.StateHome(), cli.CfgDir())

	// Place a legacy config dir under an isolated HOME so logincmd.Startup would migrate it.
	isoHome := t.TempDir()
	t.Setenv("HOME", isoHome)
	t.Setenv("USERPROFILE", isoHome)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(isoHome, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(isoHome, ".local", "state"))
	if cli.Win() {
		t.Setenv("APPDATA", filepath.Join(isoHome, "AppData", "Roaming"))
		t.Setenv("LOCALAPPDATA", filepath.Join(isoHome, "AppData", "Local"))
	}

	nw, old := cli.CfgDirs()
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "config.json"), []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. launch-hook MUST NOT run migration (nw must stay absent, stdout pure JSON).
	noticeDir := t.TempDir()
	notice := `{"text":"[a4sx ipc-proxy notice] peer notice"}`
	if err := os.WriteFile(filepath.Join(noticeDir, "info-001.json"), []byte(notice), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"launch-hook", "info-notice", noticeDir})
	if rc != 0 {
		t.Fatalf("launch-hook info-notice rc=%d stderr=%s", rc, errBuf.String())
	}
	if _, err := os.Stat(nw); !os.IsNotExist(err) {
		t.Fatalf("launch-hook must skip config migration; %s should not exist", nw)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("launch-hook stdout must be pure JSON, got %q (%v)", out.String(), err)
	}
	if parsed["systemMessage"] != "[a4sx ipc-proxy notice] peer notice" {
		t.Fatalf("unexpected info-notice JSON: %+v", parsed)
	}

	// 2. launch MUST run logincmd.Startup (migrating old -> nw).
	out.Reset()
	errBuf.Reset()
	_ = run(cli.Streams{Out: &out, Err: &errBuf}, []string{"launch", "--cell", "doesnotexist"})
	if _, err := os.Stat(filepath.Join(nw, "config.json")); err != nil {
		t.Fatalf("launch must run config migration (expected %s/config.json): %v", nw, err)
	}
}

func TestLaunchCLIFlagValidationAndExitCodes(t *testing.T) {
	testiso.Check(t, cli.Home(), cli.StateHome(), cli.CfgDir())

	usageCases := [][]string{
		{"launch", "--unknown-flag-xyz"},
		{"launch", "--local-login=false"},
		{"launch", "--no-sandbox=true"},
		{"launch", "--ipc-proxy=bogus"},
		{"launch", "--auto-allow-ipc-messages", "--no-auto-allow-ipc-messages"},
		{"launch", "--mesh"},
		{"launch", "--harness"},
	}
	for _, argv := range usageCases {
		var out, errBuf bytes.Buffer
		rc := run(cli.Streams{Out: &out, Err: &errBuf}, argv)
		if rc != 2 {
			t.Errorf("argv=%v: want exit 2 (usage error), got rc=%d out=%q err=%q", argv, rc, out.String(), errBuf.String())
		}
		if errBuf.Len() == 0 {
			t.Errorf("argv=%v: expected usage error on stderr", argv)
		}
	}

	refusalCases := []struct {
		argv []string
		want string
	}{
		{[]string{"launch"}, "--cell"},
		{[]string{"launch", "--new-cell"}, "`--new-cell` isn't in this a4sx build yet."},
		{[]string{"launch", "--new"}, "`--new` isn't in this a4sx build yet."},
		{[]string{"launch", "--join", "https://example.invalid/j"}, "`--join` isn't in this a4sx build yet."},
		{[]string{"launch", "--cell", "-", "--mesh", "lab"}, "--mesh takes a mesh id"},
		{[]string{"launch", "--cell", "c1", "--harness", "grok"}, "`--harness grok` isn't in this a4sx build yet; it starts Claude Code cells only."},
		{[]string{"launch", "--cell", "c1", "--ipc-proxy=off"}, "drop --ipc-proxy=off"},
		{[]string{"launch", "--cell", "c1", "--", "--settings", "/tmp/evil.json"}, "a4sx settings layer"},
		{[]string{"launch", "--cell", "c1", "--", "--setting-sources=user"}, "a4sx settings layer"},
	}
	if runtime.GOOS == "windows" { // a short state folder: the check of the socket path's length comes before `--cell -` is read
		t.Setenv("LOCALAPPDATA", testiso.Root())
	}
	for _, tc := range refusalCases {
		var out, errBuf bytes.Buffer
		rc := run(cli.Streams{Out: &out, Err: &errBuf}, tc.argv)
		if rc != 1 {
			t.Errorf("argv=%v: want exit 1 (refusal), got rc=%d out=%q err=%q", tc.argv, rc, out.String(), errBuf.String())
		}
		if !strings.Contains(errBuf.String(), tc.want) {
			t.Errorf("argv=%v: expected stderr to contain %q, got %q", tc.argv, tc.want, errBuf.String())
		}
	}
}

func TestLaunchHookCLISubcommands(t *testing.T) {
	testiso.Check(t, cli.Home(), cli.StateHome(), cli.CfgDir())

	origStdin := launchStdin
	t.Cleanup(func() { launchStdin = origStdin })

	// Missing and unknown hook kinds -> exit 2, empty stdout.
	for _, argv := range [][]string{{"launch-hook"}, {"launch-hook", "bogus-kind"}} {
		var out, errBuf bytes.Buffer
		rc := run(cli.Streams{Out: &out, Err: &errBuf}, argv)
		if rc != 2 || out.Len() != 0 {
			t.Fatalf("argv=%v: want rc=2 empty stdout, got rc=%d out=%q", argv, rc, out.String())
		}
	}

	// write-ask: inside cwd -> empty stdout; outside cwd -> PreToolUse ask JSON.
	// Production WriteAskHookList passes symlink-resolved cwd/home to `launch-hook write-ask`.
	cwdRaw := t.TempDir()
	cwd := cwdRaw
	if resolved, err := filepath.EvalSymlinks(cwdRaw); err == nil {
		cwd = resolved
	}
	home := cli.Home()
	if resolved, err := filepath.EvalSymlinks(home); err == nil {
		home = resolved
	}
	outside := filepath.Join(t.TempDir(), "escape.txt")
	inside := filepath.Join(cwdRaw, "ok.txt")

	launchStdin = strings.NewReader(`{"tool_input":{"file_path":` + jsonQuote(t, inside) + `},"cwd":` + jsonQuote(t, cwdRaw) + `}`)
	var out, errBuf bytes.Buffer
	if rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"launch-hook", "write-ask", cwd, "needs OK", home}); rc != 0 || out.Len() != 0 {
		t.Fatalf("write-ask inside cwd: want rc=0 empty stdout, got rc=%d out=%q", rc, out.String())
	}

	launchStdin = strings.NewReader(`{"tool_input":{"file_path":` + jsonQuote(t, outside) + `},"cwd":` + jsonQuote(t, cwdRaw) + `}`)
	out.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"launch-hook", "write-ask", cwd, "needs OK", home}); rc != 0 {
		t.Fatalf("write-ask outside cwd: rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), `"permissionDecision": "ask"`) || !strings.Contains(out.String(), `"needs OK"`) {
		t.Fatalf("write-ask outside cwd: unexpected output %q", out.String())
	}

	// sender-notice: failed delivery -> PostToolUse + block decision.
	sdir := t.TempDir()
	msgID := "abcdef0123456789"
	if err := os.WriteFile(filepath.Join(sdir, msgID+".json"), []byte(`{"text":"[a4sx ipc-proxy notice] blocked","failed":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	launchStdin = strings.NewReader(`{"tool_response":{"msg_id":"` + msgID + `"}}`)
	out.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"launch-hook", "sender-notice", sdir}); rc != 0 {
		t.Fatalf("sender-notice rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), `"decision": "block"`) || !strings.Contains(out.String(), `[a4sx ipc-proxy notice] blocked`) {
		t.Fatalf("sender-notice unexpected output: %q", out.String())
	}
}

func jsonQuote(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeCLICellFixture(t *testing.T, meshID, name, iid, base, keyVal string) cli.Cell {
	t.Helper()
	dir := filepath.Join(cli.CellsRoot(), meshID)
	if err := os.MkdirAll(cli.StateHome(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := pf.SecureDir(dir, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, name+".key")
	metaPath := filepath.Join(dir, name+".json")
	if err := cli.WritePrivate(keyPath, []byte(keyVal+"\n")); err != nil {
		t.Fatal(err)
	}
	meta := map[string]any{
		"scopes":      []string{"mesh:join"},
		"meshes":      []string{meshID},
		"name":        name,
		"instance_id": iid,
		"cells":       []string{iid},
		"base":        base,
		"mesh_name":   "climesh",
	}
	raw, _ := json.MarshalIndent(meta, "", "  ")
	if err := cli.WritePrivate(metaPath, raw); err != nil {
		t.Fatal(err)
	}
	return cli.Cell{StoredCell: cli.StoredCell{MeshID: meshID, Name: name, InstanceID: iid, Key: keyPath, MeshName: "climesh"}}
}

func buildCLIFakeHarness(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "fake_cli_harness.go")
	bin := filepath.Join(dir, "fake_cli_harness")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	code := `package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "mesh-capabilities" {
		os.Stdout.WriteString("{\"impl\":\"go\",\"mesh\":[\"a4sx-mesh/0.1\"],\"cell\":true}\n")
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "identity" {
		os.Stdout.WriteString("{\"aid\":\"Iaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"short_id\":\"abcd1234\"}\n")
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "run" {
		time.Sleep(10 * time.Second)
		return
	}
	baseURL := os.Getenv("ANTHROPIC_BASE_URL")
	tok := os.Getenv("ANTHROPIC_AUTH_TOKEN")
	client := &http.Client{Timeout: 5 * time.Second}

	probe := func(method, path, host, origin, auth string) int {
		req, err := http.NewRequest(method, baseURL+path, strings.NewReader("{}"))
		if err != nil {
			return -1
		}
		if host != "" {
			req.Host = host
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if auth != "" {
			req.Header.Set("X-Api-Key", auth)
		}
		resp, err := client.Do(req)
		if err != nil {
			return -2
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	rep := map[string]any{
		"argv":             os.Args,
		"claude_cfg_dir":   os.Getenv("CLAUDE_CONFIG_DIR"),
		"a4sx_harness":     os.Getenv("A4SX_HARNESS"),
		"a4sx_mesh_sess":   os.Getenv("A4SX_MESH_SESSION"),
		"custom_ok":        os.Getenv("CUSTOM_OK"),
		"has_api_key":      os.Getenv("ANTHROPIC_API_KEY") != "",
		"base_url":         baseURL,
		"has_auth_tok":     tok != "",
		"health_status":    probe("GET", "/_a4sx/health", "", "", ""),
		"origin_status":    probe("POST", "/v1/messages", "", "https://evil.example", tok),
		"host_status":      probe("POST", "/v1/messages", "evil.example:9999", "", tok),
		"unauth_status":    probe("POST", "/v1/messages", "", "", "wrong-secret"),
		"messages_status":  probe("POST", "/v1/messages", "", "", tok),
	}
	raw, _ := json.MarshalIndent(rep, "", "  ")
	_ = os.WriteFile(os.Getenv("FAKE_REPORT"), raw, 0o600)
}
`
	if err := os.WriteFile(src, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("go", "build", "-o", bin, src).CombinedOutput(); err != nil {
		t.Fatalf("go build fake_cli_harness: %v\n%s", err, out)
	}
	return bin
}

// shortLocalAppData makes a private folder for LOCALAPPDATA, 7 bytes longer than the system's temp folder: the
// ipc-proxy's socket below it must fit into 107 bytes (cli.WinSockPathRefusal), and below t.TempDir() it never does.
// It lies beside testiso's root, whose own name is too long for that.
func shortLocalAppData(t *testing.T) string {
	t.Helper()
	for range 100 {
		dir := filepath.Join(filepath.Dir(testiso.Root()), "a4"+strconv.FormatInt(36*36*36+rand.Int64N(35*36*36*36), 36))
		if _, err := os.Lstat(dir); err == nil {
			continue
		}
		if err := pf.MkdirPrivate(dir); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		return dir
	}
	t.Fatal("no free name for a short folder")
	return ""
}

func TestLaunchCLIEndToEndWithFakeHarness(t *testing.T) {
	testiso.Check(t, cli.Home(), cli.StateHome(), cli.CfgDir())

	// Use an isolated state/config/home root so tests never interfere with each other.
	iso := t.TempDir()
	t.Setenv("HOME", iso)
	t.Setenv("USERPROFILE", iso)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(iso, "cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(iso, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(iso, "data"))
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(iso, "user-claude"))
	if cli.Win() {
		t.Setenv("APPDATA", filepath.Join(iso, "appdata"))
		t.Setenv("LOCALAPPDATA", shortLocalAppData(t))
	} else {
		shortRun, err := os.MkdirTemp("", "rt")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(shortRun) })
		_ = os.Chmod(shortRun, 0o700)
		t.Setenv("XDG_RUNTIME_DIR", shortRun)
	}
	if err := pf.MkdirPrivate(filepath.Join(iso, "user-claude")); err != nil {
		t.Fatal(err)
	}

	const (
		canaryCellKey   = "a4sx_CLI_CANARY_CELL_KEY_99887766"
		canaryRouterTok = "rtok_CLI_CANARY_ROUTER_99887766"
		canaryEnvSecret = "sk-CLI_CANARY_ENV_SECRET_99887766"
		resumeSID       = "11223344-5566-7788-99aa-bbccddeeff00"
	)

	var gotFleetTok string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotFleetTok = r.Header.Get("X-Fleet-Token")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"id":"msg_cli_ok"}`))
	}))
	defer upstream.Close()

	mintSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+canaryCellKey {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token_type":   "router",
			"router_scope": "model",
			"token":        canaryRouterTok,
			"base_url":     upstream.URL,
			"base_urls":    []string{upstream.URL},
			"expires_in":   3600,
		})
	}))
	defer mintSrv.Close()

	mintBase := strings.TrimPrefix(mintSrv.URL, "http://")
	cell := writeCLICellFixture(t, "msh_cli1", "clicell", "ins_cli0001", mintBase, canaryCellKey)

	// 1. Verify --explain runs read-only and prints plan without launching.
	var out, errBuf bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"launch", "--cell", "clicell", "--mesh", "msh_cli1", "--explain"})
	if rc != 0 || !strings.Contains(out.String(), "a4sx launch plan:") || !strings.Contains(out.String(), "clicell") {
		t.Fatalf("--explain failed: rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}

	// 2. Full end-to-end launch via cmd/a4sx run() with fake harness & fake proxy.
	bin := buildCLIFakeHarness(t)
	cwd := t.TempDir()
	reportPath := filepath.Join(t.TempDir(), "cli-report.json")

	origDeps := launchDeps
	t.Cleanup(func() { launchDeps = origDeps })
	launchDeps = func() launch.Deps {
		return launch.Deps{
			ClaudeBin:    bin,
			ProxyBin:     bin,
			Cwd:          cwd,
			GraceTimeout: 1 * time.Second,
			Stdin:        strings.NewReader(""),
			Env: append(os.Environ(),
				"FAKE_ROLE=harness",
				"FAKE_REPORT="+reportPath,
				"ANTHROPIC_API_KEY="+canaryRouterTok,
			),
		}
	}

	out.Reset()
	errBuf.Reset()
	cliLaunchArgs := []string{
		"launch",
		"--cell", "clicell",
		"--mesh", "msh_cli1",
		"--harness", "claude-code",
		"--env", "CUSTOM_OK=yes",
		"--env", "SECRET_VAR=" + canaryEnvSecret,
		"--env", "ANTHROPIC_API_KEY=injected-should-be-blocked",
		"--env", "CLAUDE_CONFIG_DIR=/evil/hijack",
	}
	if runtime.GOOS == "darwin" {
		cliLaunchArgs = append(cliLaunchArgs, "--mesh-reduced-isolation")
	}
	cliLaunchArgs = append(cliLaunchArgs, "--", "--resume", resumeSID)
	rc = run(cli.Streams{Out: &out, Err: &errBuf}, cliLaunchArgs)
	if rc != 0 {
		t.Fatalf("a4sx launch failed: rc=%d stdout=%q stderr=%q", rc, out.String(), errBuf.String())
	}

	rawRep, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("missing fake harness report: %v", err)
	}
	var rep map[string]any
	if err := json.Unmarshal(rawRep, &rep); err != nil {
		t.Fatal(err)
	}
	overlay := filepath.Join(cli.StateHome(), cli.BrandSlug, "harness", cell.Name, "claude")
	if rep["claude_cfg_dir"] != overlay {
		t.Fatalf("CLAUDE_CONFIG_DIR hijacked or wrong: got %v, want %s", rep["claude_cfg_dir"], overlay)
	}
	if rep["a4sx_harness"] != "1" || rep["a4sx_mesh_sess"] != "1" || rep["custom_ok"] != "yes" {
		t.Fatalf("unexpected harness env markers: %+v", rep)
	}
	if rep["has_api_key"] != false {
		t.Fatalf("ANTHROPIC_API_KEY leaked or injected into harness env!")
	}
	if !strings.HasPrefix(rep["base_url"].(string), "http://127.0.0.1:") || rep["has_auth_tok"] != true {
		t.Fatalf("unexpected localapi env: %+v", rep)
	}
	// Verify localapi security gates live from inside the launched harness!
	for _, chk := range []struct {
		key  string
		want float64
	}{
		{"health_status", 200},
		{"origin_status", 403},
		{"host_status", 421},
		{"unauth_status", 401},
		{"messages_status", 200},
	} {
		if rep[chk.key] != chk.want {
			t.Errorf("localapi probe %s: got %v, want %v", chk.key, rep[chk.key], chk.want)
		}
	}
	if gotFleetTok != canaryRouterTok {
		t.Fatalf("upstream did not receive minted fleet token")
	}

	// Verify harness argv includes --settings, --append-system-prompt-file, --resume <id>, and Windows pipe.
	rawArgv, _ := rep["argv"].([]any)
	argv := make([]string, len(rawArgv))
	for i, a := range rawArgv {
		argv[i], _ = a.(string)
	}
	if !slices.Contains(argv, "--settings") || !slices.Contains(argv, "--append-system-prompt-file") || !slices.Contains(argv, "--resume") || !slices.Contains(argv, resumeSID) {
		t.Fatalf("missing expected harness argv flags: %v", argv)
	}
	if cli.Win() {
		idx := slices.Index(argv, "--messaging-socket-path")
		if idx < 0 || idx+1 >= len(argv) || !strings.HasPrefix(argv[idx+1], `\\.\pipe\LOCAL\cc-msg-`) {
			t.Fatalf("Windows harness argv missing named-pipe messaging socket: %v", argv)
		}
	}

	// Verify generated files in overlay (a4sx-settings.json, a4sx-cell-prompt.md, a4sx-diagnose.json) and privacy.
	spath := filepath.Join(overlay, launch.SettingsFile)
	sraw, err := os.ReadFile(spath)
	if err != nil {
		t.Fatalf("missing a4sx-settings.json: %v", err)
	}
	if !strings.Contains(string(sraw), "launch-hook") || !strings.Contains(string(sraw), `"A4SX_MESH_SESSION": "1"`) {
		t.Fatalf("a4sx-settings.json missing expected launch-hook or mesh env:\n%s", string(sraw))
	}
	sf, err := os.Open(spath)
	if err != nil {
		t.Fatalf("open a4sx-settings.json: %v", err)
	}
	sfi, serr := sf.Stat()
	privOK := serr == nil && pf.OwnedPrivateFile(sf, sfi, os.Getuid(), 0o077)
	_ = sf.Close()
	if !privOK {
		t.Fatalf("a4sx-settings.json must be owner-private (0600 / protected DACL), stat err=%v", serr)
	}
	if _, err := os.Stat(filepath.Join(overlay, launch.LaunchLineFile)); err != nil {
		t.Fatalf("missing a4sx-cell-prompt.md: %v", err)
	}
	if _, err := os.Stat(filepath.Join(overlay, launch.DiagFile)); err != nil {
		t.Fatalf("missing a4sx-diagnose.json: %v", err)
	}

	// Secret leak audit: NO canary secret in stdout, stderr, logs, or diagnose snapshot.
	stateDir := launch.AgentStateDir(cell.Name)
	canaries := []string{canaryCellKey, canaryRouterTok, canaryEnvSecret}
	for _, c := range canaries {
		if strings.Contains(out.String(), c) || strings.Contains(errBuf.String(), c) {
			t.Fatalf("secret %q leaked to terminal output!", c)
		}
	}
	for _, p := range []string{
		filepath.Join(stateDir, launch.ReasoningProxyLogFile),
		filepath.Join(stateDir, launch.ProxyStderrLogFile),
		filepath.Join(stateDir, launch.LaunchNoticesLog),
		filepath.Join(overlay, launch.DiagFile),
		filepath.Join(overlay, launch.LaunchLineFile),
	} {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, c := range canaries {
			if strings.Contains(string(data), c) {
				t.Fatalf("secret %q leaked into %s!", c, p)
			}
		}
	}
}
