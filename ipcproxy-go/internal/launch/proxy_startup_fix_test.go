package launch

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func buildRealIPCProxy(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "a4sx-ipc-proxy")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	testiso.BuildProxy(t, bin)
	return bin
}

func setupIsolatedLaunchHome(t *testing.T) (iso, userClaude, cwd string) {
	t.Helper()
	iso = t.TempDir()
	// Place XDG_CONFIG_HOME inside HOME (~/.config) so Linux sandbox denyRead covers
	// <XDG_CONFIG_HOME>/a4sx/session and apikey cleanly.
	cfgHome := filepath.Join(iso, ".config")
	stateHome := filepath.Join(iso, "state")
	dataHome := filepath.Join(iso, "data")
	cacheHome := filepath.Join(iso, "cache")
	userClaude = filepath.Join(iso, "user-claude")
	cwd = filepath.Join(iso, "work")
	for _, d := range []string{cfgHome, stateHome, dataHome, cacheHome, userClaude, cwd} {
		if err := pf.MkdirAllPrivate(d); err != nil {
			t.Fatalf("MkdirAllPrivate(%s): %v", d, err)
		}
	}
	t.Setenv("HOME", iso)
	t.Setenv("USERPROFILE", iso)
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("XDG_STATE_HOME", stateHome)
	t.Setenv("XDG_DATA_HOME", dataHome)
	t.Setenv("XDG_CACHE_HOME", cacheHome)
	t.Setenv("CLAUDE_CONFIG_DIR", userClaude)
	t.Setenv("A4SX_CONFIG", "")
	if cli.Win() {
		// Keep LOCALAPPDATA short so Windows AF_UNIX sun_path (<LOCALAPPDATA>\a4sx-run\a4sx\h\<short>\cc-socks\4194304.sock)
		// stays within the 107-byte limit (t.TempDir embeds the long test function name).
		shortLA, err := os.MkdirTemp("", "a4-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(shortLA) })
		localApp := filepath.Join(shortLA, "l")
		roamApp := filepath.Join(iso, "appdata")
		for _, d := range []string{localApp, roamApp} {
			if err := pf.MkdirAllPrivate(d); err != nil {
				t.Fatalf("MkdirAllPrivate(%s): %v", d, err)
			}
		}
		t.Setenv("LOCALAPPDATA", localApp)
		t.Setenv("APPDATA", roamApp)
	} else {
		shortRun, err := mkShortRuntimeDir()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(shortRun) })
		t.Setenv("XDG_RUNTIME_DIR", shortRun)
	}
	return iso, userClaude, cwd
}

func argvFlagVal(argv []string, flag string) (string, bool) {
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] == flag {
			return argv[i+1], true
		}
	}
	return "", false
}

// Fix 1: proxyIdentity invokes `a4sx-ipc-proxy identity` to create/read the real aid + short_id
// and fails closed on malformed or invalid replies.
func TestProxyIdentityCreationAndValidation(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	realProxy := buildRealIPCProxy(t)
	fake := buildFakeHelper(t)
	setupIsolatedLaunchHome(t)
	stateDir := AgentStateDir("identcell")

	aid1, short1, err := proxyIdentity(realProxy, "identcell", "isl-ab12cd", stateDir, os.Environ())
	if err != nil {
		t.Fatalf("proxyIdentity failed: %v", err)
	}
	if !proxyAidRE.MatchString(aid1) {
		t.Fatalf("aid %q does not match ^I[A-Za-z0-9_-]{43}$", aid1)
	}
	if !proxyShortIDRE.MatchString(short1) {
		t.Fatalf("short_id %q does not match ^[A-Za-z0-9_-]{8}$", short1)
	}

	// Verify identity.json was persisted next to stateDir.
	identPath := filepath.Join(filepath.Dir(stateDir), "identity.json")
	raw, err := os.ReadFile(identPath)
	if err != nil {
		t.Fatalf("missing identity.json at %s: %v", identPath, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid identity.json: %v", err)
	}
	if doc["aid"] != aid1 || doc["name"] != "identcell" || doc["island"] != "isl-ab12cd" {
		t.Fatalf("identity.json mismatch: %+v (want aid=%s)", doc, aid1)
	}

	// Second call is idempotent and returns the same identity.
	aid2, short2, err := proxyIdentity(realProxy, "identcell", "isl-ab12cd", stateDir, os.Environ())
	if err != nil || aid2 != aid1 || short2 != short1 {
		t.Fatalf("idempotent proxyIdentity mismatch: got (%q,%q,%v), want (%q,%q,nil)", aid2, short2, err, aid1, short1)
	}

	// Malformed and invalid identity replies fail closed.
	if _, _, err := proxyIdentity(fake, "identcell", "isl-ab12cd", stateDir, append(os.Environ(), "FAKE_IDENTITY_REPLY=not-json")); err == nil || !strings.Contains(err.Error(), cli.IdentityReplyUnreadableText) {
		t.Fatalf("expected unreadable reply refusal, got %v", err)
	}
	if _, _, err := proxyIdentity(fake, "identcell", "isl-ab12cd", stateDir, append(os.Environ(), `FAKE_IDENTITY_REPLY={"aid":"ins_not_an_aid","short_id":"bad"}`)); err == nil || !strings.Contains(err.Error(), cli.IdentityReplyBadText) {
		t.Fatalf("expected bad reply refusal, got %v", err)
	}
}

// Fixes 3 & 4: BuildProxyArgv passes scheme-qualified --mesh-registry and <state>/a4sx/keys for --mesh-key-root.
func TestBuildProxyArgvRegistrySchemeAndKeyRoot(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	setupIsolatedLaunchHome(t)

	cases := []struct {
		name     string
		base     string
		wantReg  string
		meshID   string
		instance string
	}{
		{
			name:     "remote_https",
			base:     "reg.example",
			wantReg:  "https://reg.example",
			meshID:   "msh_0123456789abcdef0123456789abcdef",
			instance: "ins_0123456789abcdef0123456789abcdef",
		},
		{
			name:     "loopback_http",
			base:     "127.0.0.1:9",
			wantReg:  "http://127.0.0.1:9",
			meshID:   "msh_abcdef0123456789abcdef0123456789",
			instance: "ins_abcdef0123456789abcdef0123456789",
		},
	}

	wantKeyRoot := filepath.Join(cli.StateA4sx(), "keys")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cell := writeStoredCellFixture(t, tc.meshID, tc.name, tc.instance, tc.base, "a4sx_mcl_0123456789abcdef0123456789abcdef")
			ov := OverlayResult{Overlay: "/tmp/ov", Hrun: "/tmp/hrun"}
			argv := BuildProxyArgv("/usr/bin/a4sx-ipc-proxy", &cell, &Options{HasCell: true}, "isl-abc123", ov, AgentStateDir(cell.Name), "/tmp/ov/a4sx-settings.json", "/tmp/sender", "reduced")

			gotReg, ok := argvFlagVal(argv, "--mesh-registry")
			if !ok || gotReg != tc.wantReg {
				t.Fatalf("--mesh-registry = %q (ok=%v), want %q; full argv=%v", gotReg, ok, tc.wantReg, argv)
			}
			gotRoot, ok := argvFlagVal(argv, "--mesh-key-root")
			if !ok || gotRoot != wantKeyRoot {
				t.Fatalf("--mesh-key-root = %q (ok=%v), want %q (must not be CellsRoot=%q)", gotRoot, ok, wantKeyRoot, cli.CellsRoot())
			}
			if gotRoot == cli.CellsRoot() {
				t.Fatalf("--mesh-key-root must not be cli.CellsRoot() (%q)", cli.CellsRoot())
			}
			gotCell, ok := argvFlagVal(argv, "--mesh-cell")
			if !ok || gotCell != tc.instance {
				t.Fatalf("--mesh-cell = %q (ok=%v), want %q", gotCell, ok, tc.instance)
			}
			// a cell in reduced isolation stays on its mesh whatever is saved here; the sandbox tier has no such option
			if !slices.Contains(argv, "--mesh-keep-signins") {
				t.Fatalf("reduced: --mesh-keep-signins is missing: %v", argv)
			}
			box := BuildProxyArgv("/usr/bin/a4sx-ipc-proxy", &cell, &Options{HasCell: true}, "isl-abc123", ov, AgentStateDir(cell.Name), "/tmp/ov/a4sx-settings.json", "/tmp/sender", "sandbox")
			if slices.Contains(box, "--mesh-keep-signins") {
				t.Fatalf("sandbox: %v", box)
			}
		})
	}
}

// Fix 5: ResolveDefaultIsland creates/reads the same isl-xxxxxx default-island file as attach and Python.
func TestResolveDefaultIslandParity(t *testing.T) {
	testiso.Check(t, cli.CfgDir())
	setupIsolatedLaunchHome(t)

	defaultIslandPath := filepath.Join(cli.CfgDir(), "mesh", "default-island")

	// Read-only explain path does not mutate disk when no island exists yet.
	islExplain, err := resolveIslandForLaunch("", os.Environ(), false)
	if err != nil || islExplain != "default" {
		t.Fatalf("resolveIslandForLaunch(create=false) = (%q, %v), want (\"default\", nil)", islExplain, err)
	}
	if _, statErr := os.Stat(defaultIslandPath); !os.IsNotExist(statErr) {
		t.Fatalf("explain path must not create %s (err=%v)", defaultIslandPath, statErr)
	}

	// Launch path creates <CfgDir>/mesh/default-island with isl- + 6 lowercase alnum chars.
	isl1, err := ResolveDefaultIsland("")
	if err != nil {
		t.Fatalf("ResolveDefaultIsland failed: %v", err)
	}
	if !regexp.MustCompile(`^isl-[a-z0-9]{6}$`).MatchString(isl1) {
		t.Fatalf("expected isl-[a-z0-9]{6}, got %q", isl1)
	}
	raw, err := os.ReadFile(defaultIslandPath)
	if err != nil || strings.TrimSpace(string(raw)) != isl1 {
		t.Fatalf("default-island file %s = %q err=%v, want %q", defaultIslandPath, string(raw), err, isl1)
	}

	// cli.Island() and subsequent ResolveDefaultIsland() return the exact same island.
	gotCLI, err := cli.Island()
	if err != nil || gotCLI != isl1 {
		t.Fatalf("cli.Island() = (%q, %v), want (%q, nil)", gotCLI, err, isl1)
	}
	isl2, err := ResolveDefaultIsland("")
	if err != nil || isl2 != isl1 {
		t.Fatalf("second ResolveDefaultIsland() = (%q, %v), want (%q, nil)", isl2, err, isl1)
	}

	// Explicit config.json ipc.island takes precedence.
	cfgPath := filepath.Join(t.TempDir(), "custom-config.json")
	if err := cli.WritePrivate(cfgPath, []byte(`{"ipc":{"island":"team-island-1"}}`)); err != nil {
		t.Fatal(err)
	}
	gotCfg, err := ResolveDefaultIsland(cfgPath)
	if err != nil || gotCfg != "team-island-1" {
		t.Fatalf("ResolveDefaultIsland(custom cfg) = (%q, %v), want (\"team-island-1\", nil)", gotCfg, err)
	}
}

// Fixes 2 & 6 + Adversarial checks:
// - Overlay marker stores real aid (not ins_...).
// - Existing ins_... marker is migrated ONLY when it equals THIS cell's exact cell.InstanceID.
// - Foreign aid, foreign ins_other, and symlinked overlay dir/marker are all refused.
func TestSetupOverlayLegacyInstanceIDMigrationAndRefusals(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	_, _, cwd := setupIsolatedLaunchHome(t)

	const (
		cellIID     = "ins_0123456789abcdef0123456789abcdef"
		otherIID    = "ins_fedcba9876543210fedcba9876543210"
		realAid     = "Iaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		realShort   = "abcd1234"
		foreignAid  = "Ibbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		foreignShrt = "efgh5678"
	)

	// Seed an existing overlay written by an older buggy Go launch build holding cell.InstanceID.
	ovDir := filepath.Join(cli.StateHome(), cli.BrandSlug, "harness", "migcell", "claude")
	if err := pf.SecureDir(ovDir, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	markPath := filepath.Join(ovDir, OverlayMarker)
	if err := cli.WritePrivate(markPath, []byte(cellIID+"\n")); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(ovDir, ".claude.json"), []byte(`{"preserved":"yes"}`)); err != nil {
		t.Fatal(err)
	}

	// 1. Adversarial: another cell's instance ID must NOT migrate this overlay.
	if _, err := SetupOverlayForCell("migcell", realAid, realShort, cwd, otherIID); err == nil || !strings.Contains(err.Error(), "another agent identity") {
		t.Fatalf("expected foreign ins_other refusal, got %v", err)
	}
	if b, _ := os.ReadFile(markPath); strings.TrimSpace(string(b)) != cellIID {
		t.Fatalf("marker modified on foreign ins_other refusal: got %q", string(b))
	}

	// 2. Adversarial: plain SetupOverlay (no legacy cell ID) still refuses ins_... marker.
	if _, err := SetupOverlay("migcell", realAid, realShort, cwd); err == nil || !strings.Contains(err.Error(), "another agent identity") {
		t.Fatalf("expected SetupOverlay without legacy ID to refuse ins_... marker, got %v", err)
	}

	// 3. Upgrade migration: exact matching cell.InstanceID migrates cleanly to realAid.
	res, err := SetupOverlayForCell("migcell", realAid, realShort, cwd, cellIID)
	if err != nil {
		t.Fatalf("expected same-cell ins_... migration to succeed, got %v", err)
	}
	if b, err := os.ReadFile(markPath); err != nil || string(b) != realAid+"\n" {
		t.Fatalf("migrated overlay marker = %q err=%v, want %q", string(b), err, realAid+"\n")
	}
	if b, err := os.ReadFile(filepath.Join(res.Hrun, HrunMarker)); err != nil || string(b) != realAid+"\n" {
		t.Fatalf("hrun marker = %q err=%v, want %q", string(b), err, realAid+"\n")
	}
	if b, err := os.ReadFile(filepath.Join(ovDir, ".claude.json")); err != nil || !strings.Contains(string(b), `"preserved"`) {
		t.Fatalf("existing overlay .claude.json not preserved across migration: %q err=%v", string(b), err)
	}

	// 4. Adversarial: after migration, a foreign real aid is still refused even if cellIID is passed.
	if _, err := SetupOverlayForCell("migcell", foreignAid, foreignShrt, cwd, cellIID); err == nil || !strings.Contains(err.Error(), "another agent identity") {
		t.Fatalf("expected foreign real aid refusal after migration, got %v", err)
	}
	if b, _ := os.ReadFile(markPath); string(b) != realAid+"\n" {
		t.Fatalf("marker changed on foreign aid refusal: %q", string(b))
	}

	// 5. Adversarial: symlinked .a4sx-overlay marker pointing to a file holding cellIID is refused.
	symMarkOv := filepath.Join(cli.StateHome(), cli.BrandSlug, "harness", "symmark", "claude")
	if err := pf.SecureDir(symMarkOv, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	targetMark := filepath.Join(t.TempDir(), "target-marker")
	if err := cli.WritePrivate(targetMark, []byte(cellIID+"\n")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetMark, filepath.Join(symMarkOv, OverlayMarker)); err == nil {
		if _, err := SetupOverlayForCell("symmark", realAid, realShort, cwd, cellIID); err == nil {
			t.Fatalf("expected symlinked .a4sx-overlay marker to be refused even when target holds cell.InstanceID")
		}
	} else {
		t.Logf("skipping symlinked marker sub-check (symlink unavailable: %v)", err)
	}

	// 6. Adversarial: symlinked overlay directory is refused even when target holds cellIID.
	realTargetDir := filepath.Join(t.TempDir(), "real-ov")
	if err := pf.MkdirAllPrivate(realTargetDir); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(realTargetDir, OverlayMarker), []byte(cellIID+"\n")); err != nil {
		t.Fatal(err)
	}
	symParent := filepath.Join(cli.StateHome(), cli.BrandSlug, "harness", "symdir")
	if err := pf.SecureDir(symParent, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realTargetDir, filepath.Join(symParent, "claude")); err == nil {
		if _, err := SetupOverlayForCell("symdir", realAid, realShort, cwd, cellIID); err == nil {
			t.Fatalf("expected symlinked overlay directory to be refused")
		}
	} else {
		t.Logf("skipping symlinked overlay dir sub-check (symlink unavailable: %v)", err)
	}
}

// Real a4sx-ipc-proxy E2E proof:
// Builds the real a4sx-ipc-proxy binary, runs Go launch (RunWithDeps) in a throwaway home
// against a non-routable base (127.0.0.1:9), and proves:
//   - real a4sx-ipc-proxy starts cleanly and stays running (no exit 3 / no identity / overlay marker / bad_registry)
//   - real a4sx-ipc-proxy registers in the island registry reporting the exact identity (aid) matching identity.json and .a4sx-overlay
//   - mesh keys are created/read under <state>/a4sx/keys/<name>/mesh/<meshID> (NOT keys/cells/<name>)
//   - upgrade from an old ins_... overlay marker works end-to-end with the real proxy!
func TestRealIPCProxyEndToEndLaunch(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot(), cli.CfgDir())
	realProxy := buildRealIPCProxy(t)
	standInHarness := buildFakeHelper(t)
	_, _, cwd := setupIsolatedLaunchHome(t)

	const (
		meshID   = "msh_0123456789abcdef0123456789abcdef"
		cellName = "reale2e"
		cellIID  = "ins_0123456789abcdef0123456789abcdef"
		cellKey  = "a4sx_mcl_0123456789abcdef0123456789abcdef"
		deadBase = "127.0.0.1:9"
	)

	cell := writeStoredCellFixture(t, meshID, cellName, cellIID, deadBase, cellKey)
	stateDir := AgentStateDir(cell.Name)
	overlayDir := filepath.Join(cli.StateHome(), cli.BrandSlug, "harness", cell.Name, "claude")

	// Pre-seed an old buggy Go launch overlay marker (ins_...) to prove upgrade migration E2E too.
	if err := pf.SecureDir(overlayDir, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(overlayDir, OverlayMarker), []byte(cellIID+"\n")); err != nil {
		t.Fatal(err)
	}

	// Use StopCh to keep the stand-in harness alive until the REAL proxy has registered in the
	// island registry and created its mesh key directory under <state>/a4sx/keys/<name>.
	stopCh := make(chan struct{})
	pollCancel := make(chan struct{})
	var pollWG sync.WaitGroup
	var regAid, regName string
	var regPID int
	var keyDirSeen bool
	var proxySawReady bool

	pollWG.Add(1)
	go func() {
		defer pollWG.Done()
		defer close(stopCh)
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case <-pollCancel:
				return
			default:
			}
			isl, _ := cli.Island()
			if isl != "" {
				if regDir, _ := pf.DefaultRegistry(isl); regDir != "" {
					if ents, err := os.ReadDir(regDir); err == nil {
						for _, e := range ents {
							if !strings.HasSuffix(e.Name(), ".json") {
								continue
							}
							b, err := os.ReadFile(filepath.Join(regDir, e.Name()))
							if err != nil {
								continue
							}
							var doc map[string]any
							if json.Unmarshal(b, &doc) == nil && doc["name"] == cellName {
								regName, _ = doc["name"].(string)
								regAid, _ = doc["aid"].(string)
								if pfVal, ok := doc["pid"].(float64); ok {
									regPID = int(pfVal)
								}
							}
						}
					}
				}
			}
			wantKeyDir := filepath.Join(cli.StateA4sx(), "keys", cellName, "mesh", meshID)
			if fi, err := os.Stat(wantKeyDir); err == nil && fi.IsDir() {
				keyDirSeen = true
			}
			if regAid != "" && regPID > 0 && keyDirSeen {
				proxySawReady = true
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()

	var outBuf, errBuf bytes.Buffer
	launchArgs := []string{"--cell", cellName, "--local-login"}
	if runtime.GOOS == "darwin" {
		launchArgs = append(launchArgs, "--mesh-reduced-isolation")
	}
	_ = RunWithDeps(launchArgs, cli.Streams{Out: &outBuf, Err: &errBuf}, Deps{
		ClaudeBin:    standInHarness,
		ProxyBin:     realProxy,
		Cwd:          cwd,
		GraceTimeout: 3 * time.Second,
		StopCh:       stopCh,
		Env:          append(os.Environ(), "FAKE_MODE=harness", "FAKE_SLEEP_MS=20000", "FAKE_EXIT=0"),
	})
	close(pollCancel)
	pollWG.Wait()

	proxyLog, _ := os.ReadFile(filepath.Join(stateDir, ProxyStderrLogFile))
	stderrText := errBuf.String()
	logText := string(proxyLog)

	// 1. Real proxy must NOT have died early or hit any of the 6 startup failures.
	for _, forbidden := range []string{
		"the ipc-proxy stopped",
		"this session has no peers now",
		"no identity",
		"overlay marker",
		"bad_registry",
		"refusing to start",
		"does not run on",
		"--mesh needs",
	} {
		if strings.Contains(stderrText, forbidden) || strings.Contains(logText, forbidden) {
			t.Fatalf("real a4sx-ipc-proxy hit forbidden failure %q\nstderr:\n%s\nproxy.stderr.log:\n%s", forbidden, stderrText, logText)
		}
	}
	if !proxySawReady {
		t.Fatalf("real a4sx-ipc-proxy did not become ready (regAid=%q regPID=%d keyDirSeen=%v)\nstderr:\n%s\nproxy.stderr.log:\n%s",
			regAid, regPID, keyDirSeen, stderrText, logText)
	}

	// 2. Verify island parity: isl-xxxxxx created in default-island.
	isl, err := cli.Island()
	if err != nil || !regexp.MustCompile(`^isl-[a-z0-9]{6}$`).MatchString(isl) {
		t.Fatalf("expected isl-[a-z0-9]{6} from cli.Island(), got (%q, %v)", isl, err)
	}

	// 3. Verify the running proxy's reported identity matches `a4sx-ipc-proxy identity`,
	//    identity.json, AND the migrated .a4sx-overlay marker (never ins_...).
	wantAid, wantShort, err := proxyIdentity(realProxy, cellName, isl, stateDir, os.Environ())
	if err != nil {
		t.Fatalf("re-reading proxy identity failed: %v", err)
	}
	if regAid != wantAid || regName != cellName {
		t.Fatalf("running proxy registry identity mismatch: got (aid=%q, name=%q), want (aid=%q, name=%q)", regAid, regName, wantAid, cellName)
	}
	markBytes, err := os.ReadFile(filepath.Join(overlayDir, OverlayMarker))
	if err != nil || strings.TrimSpace(string(markBytes)) != wantAid {
		t.Fatalf("overlay marker = %q err=%v, want real aid %q (short_id=%q)", string(markBytes), err, wantAid, wantShort)
	}
	if strings.HasPrefix(strings.TrimSpace(string(markBytes)), "ins_") {
		t.Fatalf("overlay marker still holds ins_... instead of real aid: %q", string(markBytes))
	}

	// 4. Verify mesh keys live under <state>/a4sx/keys/<name>/mesh/<meshID>, NOT keys/cells/<name>.
	wantKeyDir := filepath.Join(cli.StateA4sx(), "keys", cellName, "mesh", meshID)
	if fi, err := os.Stat(wantKeyDir); err != nil || !fi.IsDir() {
		t.Fatalf("expected real proxy mesh key dir at %s, err=%v", wantKeyDir, err)
	}
	wrongKeyDir := filepath.Join(cli.CellsRoot(), cellName)
	if _, err := os.Stat(wrongKeyDir); err == nil {
		t.Fatalf("unexpected mesh key dir created under CellsRoot: %s", wrongKeyDir)
	}

	// 5. Verify diagnose snapshot recorded the live proxy PID.
	diagBytes, err := os.ReadFile(filepath.Join(overlayDir, DiagFile))
	if err != nil {
		t.Fatalf("missing diagnose snapshot: %v", err)
	}
	var diag DiagnoseSnapshot
	if err := json.Unmarshal(diagBytes, &diag); err != nil || diag.ProxyPID <= 0 {
		t.Fatalf("expected ProxyPID > 0 in diagnose snapshot, got %+v err=%v", diag, err)
	}
}

// R3 Blocker fix: Never silently disable sandbox on macOS (darwin).
// Tests injectable goos ("darwin", "linux", "windows") for:
//   - darwin mesh cell without --mesh-reduced-isolation -> refused with TextMacCellReducedRequired (nothing started, no default-island created)
//   - darwin mesh cell with --mesh-isolated -> refused with TextMacCellIsolatedRefused (points to --mesh-reduced-isolation, NOT "Start it without --mesh-isolated")
//   - darwin mesh cell with --mesh-reduced-isolation -> runs with sandbox=false and warns on every start with mesh name + no-keep-signins text
//   - darwin mesh cell with --no-sandbox -> still refused with TextRefuseNoSandboxCell
//   - darwin non-mesh cell without --no-sandbox -> refused with TextMacNoSandbox (nothing started, no default-island created)
//   - darwin non-mesh cell with --no-sandbox -> succeeds end-to-end (ParseFlagsForOS + resolvePlatformIsolation)
//   - linux and windows keep their existing sandbox/tier behavior unchanged
func TestPlatformIsolationMacOSLinuxWindows(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot(), cli.CfgDir())
	bin := buildFakeHelper(t)
	_, _, cwd := setupIsolatedLaunchHome(t)

	meshCell := &cli.Cell{StoredCell: cli.StoredCell{
		MeshID:     "msh_0123456789abcdef0123456789abcdef",
		MeshName:   "prod-mesh",
		Name:       "maccell",
		InstanceID: "ins_0123456789abcdef0123456789abcdef",
	}}
	standaloneCell := &cli.Cell{StoredCell: cli.StoredCell{
		MeshID:     "",
		Name:       "localcell",
		InstanceID: "ins_fedcba9876543210fedcba9876543210",
	}}

	// 1. Unit checks across all three GOOS values.
	if _, _, err := resolvePlatformIsolation("darwin", &Options{HasCell: true}, meshCell); err == nil || !strings.Contains(err.Error(), "Add --mesh-reduced-isolation to accept that for this start.") {
		t.Fatalf("darwin mesh without --mesh-reduced-isolation must refuse with TextMacCellReducedRequired, got %v", err)
	}
	if _, _, err := resolvePlatformIsolation("darwin", &Options{HasCell: true, MeshIsolated: true}, meshCell); err == nil ||
		!strings.Contains(err.Error(), "Start without --mesh-isolated and add --mesh-reduced-isolation to accept reduced isolation for this start.") ||
		strings.Contains(err.Error(), "Start it without --mesh-isolated") {
		t.Fatalf("darwin mesh with --mesh-isolated must refuse with TextMacCellIsolatedRefused, got %v", err)
	}
	if _, _, err := resolvePlatformIsolation("darwin", &Options{HasCell: true, NoSandbox: true}, meshCell); err == nil || !strings.Contains(err.Error(), "--cell can't be combined with --no-sandbox") {
		t.Fatalf("darwin mesh with --no-sandbox must refuse with TextRefuseNoSandboxCell, got %v", err)
	}
	sb, warn, err := resolvePlatformIsolation("darwin", &Options{HasCell: true, MeshReducedIsolation: true}, meshCell)
	if err != nil || sb != false ||
		!strings.Contains(warn, "Reduced isolation for «prod-mesh»") ||
		strings.Contains(warn, "«maccell»") ||
		!strings.Contains(warn, "it can read and use the a4sx sign-ins and keys saved on this host") ||
		strings.Contains(warn, "It can't use any other a4sx sign-in") {
		t.Fatalf("darwin mesh with --mesh-reduced-isolation = (sb=%v, warn=%q, err=%v)", sb, warn, err)
	}
	if _, _, err := resolvePlatformIsolation("darwin", &Options{HasCell: true}, standaloneCell); err == nil || !strings.Contains(err.Error(), TextMacNoSandbox) {
		t.Fatalf("darwin non-mesh without --no-sandbox must refuse with TextMacNoSandbox, got %v", err)
	}
	sb, warn, err = resolvePlatformIsolation("darwin", &Options{HasCell: true, NoSandbox: true}, standaloneCell)
	if err != nil || sb != false || warn != "" {
		t.Fatalf("darwin non-mesh with --no-sandbox = (sb=%v, warn=%q, err=%v)", sb, warn, err)
	}
	sb, warn, err = resolvePlatformIsolation("linux", &Options{HasCell: true}, meshCell)
	if err != nil || sb != true || warn != "" {
		t.Fatalf("linux mesh default must keep sandbox=true, got (sb=%v, warn=%q, err=%v)", sb, warn, err)
	}
	sb, warn, err = resolvePlatformIsolation("windows", &Options{HasCell: true}, meshCell)
	if err != nil || sb != false || warn != "" {
		t.Fatalf("windows mesh must keep unchanged behavior (sb=false), got (sb=%v, warn=%q, err=%v)", sb, warn, err)
	}

	// 2. End-to-end RunWithDeps with injected GOOS="darwin":
	// (a) Mesh cell without --mesh-reduced-isolation is refused BEFORE creating default-island, overlay, or starting harness.
	writeStoredCellFixture(t, "msh_0123456789abcdef0123456789abcdef", "maccell", "ins_0123456789abcdef0123456789abcdef", "127.0.0.1:9", "a4sx_mcl_0123456789abcdef0123456789abcdef")
	defaultIslandPath := filepath.Join(cli.CfgDir(), "mesh", "default-island")
	reportPath := filepath.Join(t.TempDir(), "should-not-run.json")
	var outBuf, errBuf bytes.Buffer
	rc := RunWithDeps([]string{"--cell", "maccell", "--local-login"}, cli.Streams{Out: &outBuf, Err: &errBuf}, Deps{
		ClaudeBin: bin,
		ProxyBin:  bin,
		GOOS:      "darwin",
		Cwd:       cwd,
		Env:       append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+reportPath),
	})
	if rc == 0 {
		t.Fatalf("expected non-zero exit on darwin mesh cell without --mesh-reduced-isolation; stderr=%q", errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "Add --mesh-reduced-isolation to accept that for this start.") {
		t.Fatalf("expected TextMacCellReducedRequired on stderr, got: %q", errBuf.String())
	}
	if _, statErr := os.Stat(reportPath); statErr == nil {
		t.Fatalf("harness ran despite darwin refusal")
	}
	if _, statErr := os.Stat(filepath.Join(cli.StateHome(), cli.BrandSlug, "harness", "maccell", "claude")); statErr == nil {
		t.Fatalf("overlay created despite darwin refusal")
	}
	if _, statErr := os.Stat(defaultIslandPath); !os.IsNotExist(statErr) {
		t.Fatalf("default-island created despite darwin refusal (%v); 'Nothing was stored.' must hold", statErr)
	}

	// (b) Mesh cell with --no-sandbox on darwin is still refused with TextRefuseNoSandboxCell (no default-island created).
	outBuf.Reset()
	errBuf.Reset()
	rc = RunWithDeps([]string{"--cell", "maccell", "--no-sandbox", "--local-login"}, cli.Streams{Out: &outBuf, Err: &errBuf}, Deps{
		ClaudeBin: bin,
		ProxyBin:  bin,
		GOOS:      "darwin",
		Cwd:       cwd,
		Env:       append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+reportPath),
	})
	if rc == 0 || !strings.Contains(errBuf.String(), "--cell can't be combined with --no-sandbox") {
		t.Fatalf("expected darwin mesh cell --no-sandbox refusal, got rc=%d stderr=%q", rc, errBuf.String())
	}
	if _, statErr := os.Stat(defaultIslandPath); !os.IsNotExist(statErr) {
		t.Fatalf("default-island created despite darwin mesh --no-sandbox refusal (%v)", statErr)
	}

	// (c) Non-mesh (standalone) cell on darwin without --no-sandbox is refused with TextMacNoSandbox (no default-island created).
	writeStoredCellFixture(t, "", "localcell", "ins_fedcba9876543210fedcba9876543210", "127.0.0.1:9", "a4sx_mcl_fedcba9876543210fedcba9876543210")
	outBuf.Reset()
	errBuf.Reset()
	rc = RunWithDeps([]string{"--cell", "localcell", "--local-login"}, cli.Streams{Out: &outBuf, Err: &errBuf}, Deps{
		ClaudeBin: bin,
		SkipProxy: true,
		GOOS:      "darwin",
		Cwd:       cwd,
		Env:       append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+reportPath),
	})
	if rc == 0 || !strings.Contains(errBuf.String(), TextMacNoSandbox) {
		t.Fatalf("expected darwin non-mesh refusal with TextMacNoSandbox, got rc=%d stderr=%q", rc, errBuf.String())
	}
	if _, statErr := os.Stat(defaultIslandPath); !os.IsNotExist(statErr) {
		t.Fatalf("default-island created despite darwin non-mesh refusal (%v)", statErr)
	}

	// (d) Non-mesh (standalone) cell on darwin WITH --no-sandbox succeeds end-to-end!
	outBuf.Reset()
	errBuf.Reset()
	standaloneRep := filepath.Join(t.TempDir(), "standalone-run.json")
	rc = RunWithDeps([]string{"--cell", "localcell", "--no-sandbox", "--local-login"}, cli.Streams{Out: &outBuf, Err: &errBuf}, Deps{
		ClaudeBin: bin,
		SkipProxy: true,
		GOOS:      "darwin",
		Cwd:       cwd,
		Env:       append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+standaloneRep, "FAKE_EXIT=0"),
	})
	if rc != 0 {
		t.Fatalf("expected darwin non-mesh cell with --no-sandbox to succeed, got rc=%d stderr=%q", rc, errBuf.String())
	}
	if _, statErr := os.Stat(standaloneRep); statErr != nil {
		t.Fatalf("expected standalone harness report to exist: %v", statErr)
	}

	// (e) Mesh cell WITH --mesh-reduced-isolation succeeds on darwin and emits mesh-name + no-keep warning on EVERY start.
	for runNum := 1; runNum <= 2; runNum++ {
		outBuf.Reset()
		errBuf.Reset()
		rep := filepath.Join(t.TempDir(), "run.json")
		rc = RunWithDeps([]string{"--cell", "maccell", "--local-login", "--mesh-reduced-isolation"}, cli.Streams{Out: &outBuf, Err: &errBuf}, Deps{
			ClaudeBin: bin,
			ProxyBin:  bin,
			GOOS:      "darwin",
			Cwd:       cwd,
			Env:       append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+rep, "FAKE_EXIT=0"),
		})
		if rc != 0 {
			t.Fatalf("darwin run #%d with --mesh-reduced-isolation failed: rc=%d stderr=%q", runNum, rc, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "Reduced isolation for «testmesh»") ||
			strings.Contains(errBuf.String(), "Reduced isolation for «maccell»") ||
			!strings.Contains(errBuf.String(), "it can read and use the a4sx sign-ins and keys saved on this host") ||
			strings.Contains(errBuf.String(), "It can't use any other a4sx sign-in") {
			t.Fatalf("darwin run #%d unexpected reduced-isolation warning on stderr: %q", runNum, errBuf.String())
		}
	}
}

// resolveIslandForLaunch fails closed on broken, unreadable, symlinked,
// missing --config, or non-string ipc.island; only missing user config.json falls through to default-island,
// and valid --config without ipc.island goes straight to default-island (NOT user config.json).
func TestResolveDefaultIslandConfigFailClosed(t *testing.T) {
	testiso.Check(t, cli.CfgDir())

	// (1) Missing user's own config.json -> creates and uses default-island.
	t.Run("missing_own_config_uses_default_island", func(t *testing.T) {
		setupIsolatedLaunchHome(t)
		isl, err := resolveIslandForLaunch("", os.Environ(), true)
		if err != nil || !regexp.MustCompile(`^isl-[a-z0-9]{6}$`).MatchString(isl) {
			t.Fatalf("got (%q, %v), want isl-xxxxxx", isl, err)
		}
	})

	// (2) Broken JSON in user's own config.json -> fails closed (never creates default-island).
	t.Run("broken_own_config_fails_closed", func(t *testing.T) {
		setupIsolatedLaunchHome(t)
		if err := pf.MkdirAllPrivate(cli.CfgDir()); err != nil {
			t.Fatal(err)
		}
		if err := cli.WritePrivate(filepath.Join(cli.CfgDir(), "config.json"), []byte("{not valid json")); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveIslandForLaunch("", os.Environ(), true); err == nil || !strings.Contains(err.Error(), "not valid JSON") {
			t.Fatalf("expected invalid JSON refusal, got %v", err)
		}
		if _, err := os.Stat(filepath.Join(cli.CfgDir(), "mesh", "default-island")); !os.IsNotExist(err) {
			t.Fatalf("default-island must not be created when config.json is broken")
		}
	})

	// (3) Missing explicit --config -> fails closed (never falls through to default-island).
	t.Run("missing_explicit_config_fails_closed", func(t *testing.T) {
		setupIsolatedLaunchHome(t)
		missing := filepath.Join(t.TempDir(), "does-not-exist.json")
		if _, err := resolveIslandForLaunch(missing, os.Environ(), true); err == nil || !strings.Contains(err.Error(), "not found") {
			t.Fatalf("expected missing --config refusal, got %v", err)
		}
	})

	// (4) Non-string ipc.island (e.g. "island": 5) -> fails closed.
	t.Run("non_string_island_fails_closed", func(t *testing.T) {
		setupIsolatedLaunchHome(t)
		cfg := filepath.Join(t.TempDir(), "bad-island.json")
		if err := cli.WritePrivate(cfg, []byte(`{"ipc":{"island":5}}`)); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveIslandForLaunch(cfg, os.Environ(), true); err == nil || !strings.Contains(err.Error(), cli.IslandBadText) {
			t.Fatalf("expected ipc.island bad refusal, got %v", err)
		}
	})

	// (5a) Symlinked config file -> valid JSON follows cleanly (matching Python _load_config / dotfiles).
	t.Run("symlinked_config_valid_follows", func(t *testing.T) {
		setupIsolatedLaunchHome(t)
		realCfg := filepath.Join(t.TempDir(), "real.json")
		if err := cli.WritePrivate(realCfg, []byte(`{"ipc":{"island":"team-a"}}`)); err != nil {
			t.Fatal(err)
		}
		symCfg := filepath.Join(t.TempDir(), "sym.json")
		if err := os.Symlink(realCfg, symCfg); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		got, err := resolveIslandForLaunch(symCfg, os.Environ(), true)
		if err != nil || got != "team-a" {
			t.Fatalf("symlinked valid config = (%q, %v), want (\"team-a\", nil)", got, err)
		}
	})

	// (5b) Symlinked config file -> broken JSON fails closed (never falls back to default-island).
	t.Run("symlinked_config_broken_json_fails_closed", func(t *testing.T) {
		setupIsolatedLaunchHome(t)
		realCfg := filepath.Join(t.TempDir(), "broken.json")
		if err := cli.WritePrivate(realCfg, []byte("{broken json")); err != nil {
			t.Fatal(err)
		}
		if err := pf.MkdirAllPrivate(cli.CfgDir()); err != nil {
			t.Fatal(err)
		}
		ownCfg := filepath.Join(cli.CfgDir(), "config.json")
		if err := os.Symlink(realCfg, ownCfg); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := resolveIslandForLaunch("", os.Environ(), true); err == nil || !strings.Contains(err.Error(), "not valid JSON") {
			t.Fatalf("expected invalid JSON refusal on symlinked config, got %v", err)
		}
		if _, err := os.Stat(filepath.Join(cli.CfgDir(), "mesh", "default-island")); !os.IsNotExist(err) {
			t.Fatalf("default-island must not be created when symlinked config is broken")
		}
	})

	// (5c) Dangling symlink config (both explicit --config and own config.json) fails closed.
	t.Run("dangling_symlink_config_fails_closed", func(t *testing.T) {
		setupIsolatedLaunchHome(t)
		if err := pf.MkdirAllPrivate(cli.CfgDir()); err != nil {
			t.Fatal(err)
		}
		missingTarget := filepath.Join(t.TempDir(), "missing-target.json")
		ownCfg := filepath.Join(cli.CfgDir(), "config.json")
		if err := os.Symlink(missingTarget, ownCfg); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := resolveIslandForLaunch("", os.Environ(), true); err == nil {
			t.Fatalf("expected dangling own config.json symlink to fail closed")
		}
		if _, err := resolveIslandForLaunch(ownCfg, os.Environ(), true); err == nil {
			t.Fatalf("expected dangling explicit --config symlink to fail closed")
		}
		if _, err := os.Stat(filepath.Join(cli.CfgDir(), "mesh", "default-island")); !os.IsNotExist(err) {
			t.Fatalf("default-island must not be created when config symlink is dangling")
		}
	})

	// (6) Unreadable config file (Unix chmod 0000) -> fails closed.
	t.Run("unreadable_config_fails_closed", func(t *testing.T) {
		if cli.Win() || os.Geteuid() == 0 {
			t.Skip("POSIX non-root chmod 0000 check")
		}
		setupIsolatedLaunchHome(t)
		cfg := filepath.Join(t.TempDir(), "unreadable.json")
		if err := os.WriteFile(cfg, []byte(`{"ipc":{"island":"team-a"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(cfg, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cfg, 0o600) })
		if _, err := resolveIslandForLaunch(cfg, os.Environ(), true); err == nil {
			t.Fatalf("expected unreadable config file to fail closed")
		}
	})

	// (7) Valid explicit --config without ipc.island goes straight to default-island (NOT user's config.json).
	t.Run("explicit_config_without_island_ignores_user_config", func(t *testing.T) {
		setupIsolatedLaunchHome(t)
		if err := pf.MkdirAllPrivate(cli.CfgDir()); err != nil {
			t.Fatal(err)
		}
		if err := cli.WritePrivate(filepath.Join(cli.CfgDir(), "config.json"), []byte(`{"ipc":{"island":"user-own-island"}}`)); err != nil {
			t.Fatal(err)
		}
		explicitCfg := filepath.Join(t.TempDir(), "explicit.json")
		if err := cli.WritePrivate(explicitCfg, []byte(`{"ipc":{}}`)); err != nil {
			t.Fatal(err)
		}
		isl, err := resolveIslandForLaunch(explicitCfg, os.Environ(), true)
		if err != nil {
			t.Fatalf("resolveIslandForLaunch(explicitCfg) failed: %v", err)
		}
		if isl == "user-own-island" || !regexp.MustCompile(`^isl-[a-z0-9]{6}$`).MatchString(isl) {
			t.Fatalf("expected fresh isl-xxxxxx from default-island (not user-own-island), got %q", isl)
		}
	})
}

// R2 Item 2.1: ResolveDefaultIsland hardening (symlinks, empty/oversized/control-char files,
// open Unix perms, and concurrent goroutine startup convergence).
func TestResolveDefaultIslandHardeningAndConcurrency(t *testing.T) {
	testiso.Check(t, cli.CfgDir())

	t.Run("empty_file_refused_not_overwritten", func(t *testing.T) {
		setupIsolatedLaunchHome(t)
		meshDir := filepath.Join(cli.CfgDir(), "mesh")
		if err := pf.MkdirAllPrivate(meshDir); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(meshDir, "default-island")
		if err := cli.WritePrivate(p, []byte("")); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveDefaultIsland(""); err == nil {
			t.Fatalf("expected empty default-island file to be refused")
		}
		if b, _ := os.ReadFile(p); len(b) != 0 {
			t.Fatalf("empty default-island was overwritten: %q", string(b))
		}
	})

	t.Run("oversized_and_control_char_refused", func(t *testing.T) {
		setupIsolatedLaunchHome(t)
		meshDir := filepath.Join(cli.CfgDir(), "mesh")
		if err := pf.MkdirAllPrivate(meshDir); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(meshDir, "default-island")
		if err := cli.WritePrivate(p, []byte(strings.Repeat("a", 300)+"\n")); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveDefaultIsland(""); err == nil {
			t.Fatalf("expected oversized (>256B) default-island to be refused")
		}
		if err := cli.WritePrivate(p, []byte("isl-abc123\x00\n")); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveDefaultIsland(""); err == nil {
			t.Fatalf("expected NUL/control-char default-island to be refused")
		}
	})

	t.Run("symlinked_default_island_refused", func(t *testing.T) {
		setupIsolatedLaunchHome(t)
		meshDir := filepath.Join(cli.CfgDir(), "mesh")
		if err := pf.MkdirAllPrivate(meshDir); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(t.TempDir(), "real-island")
		if err := cli.WritePrivate(target, []byte("isl-sym123\n")); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(meshDir, "default-island")
		if err := os.Symlink(target, p); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := ResolveDefaultIsland(""); err == nil {
			t.Fatalf("expected symlinked default-island to be refused")
		}
	})

	t.Run("unix_perms_0644_tightened_and_group_world_writable_refused", func(t *testing.T) {
		if cli.Win() {
			t.Skip("Unix file mode check")
		}
		setupIsolatedLaunchHome(t)
		meshDir := filepath.Join(cli.CfgDir(), "mesh")
		if err := pf.MkdirAllPrivate(meshDir); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(meshDir, "default-island")
		if err := os.WriteFile(p, []byte("isl-abc123\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := ResolveDefaultIsland("")
		if err != nil || got != "isl-abc123" {
			t.Fatalf("expected user-owned 0644 default-island to tighten and succeed, got (%q, %v)", got, err)
		}
		if fi, statErr := os.Lstat(p); statErr != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0644 default-island tightened to 0600, got mode=%v err=%v", fi.Mode().Perm(), statErr)
		}
		for _, badPerm := range []os.FileMode{0o664, 0o666} {
			if err := os.Chmod(p, badPerm); err != nil {
				t.Fatal(err)
			}
			_, err := ResolveDefaultIsland("")
			if err == nil {
				t.Fatalf("expected %04o default-island to be refused on Unix", badPerm)
			}
			if !strings.Contains(err.Error(), "others can write to it") || !strings.Contains(err.Error(), "chmod go-w") || strings.Contains(err.Error(), "does not hold a valid island id") {
				t.Fatalf("expected clear permissions error for %04o, got: %v", badPerm, err)
			}
		}
	})

	t.Run("mesh_dir_0755_tightened_on_unix", func(t *testing.T) {
		if cli.Win() {
			t.Skip("Unix dir mode check")
		}
		setupIsolatedLaunchHome(t)
		meshDir := filepath.Join(cli.CfgDir(), "mesh")
		if err := os.MkdirAll(meshDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(meshDir, 0o755); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(meshDir, "default-island")
		if err := os.WriteFile(p, []byte("isl-dir755\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := ResolveDefaultIsland("")
		if err != nil || got != "isl-dir755" {
			t.Fatalf("expected user-owned 0755 mesh dir to tighten and succeed, got (%q, %v)", got, err)
		}
		if fi, statErr := os.Lstat(meshDir); statErr != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("expected 0755 mesh dir tightened to 0700, got mode=%v err=%v", fi.Mode().Perm(), statErr)
		}
	})

	t.Run("linked_parent_dirs_allowed", func(t *testing.T) {
		_, _, cwd := setupIsolatedLaunchHome(t)
		realCfgA4sx := filepath.Join(t.TempDir(), "real-cfg-a4sx")
		realStateA4sx := filepath.Join(t.TempDir(), "real-state-a4sx")
		for _, d := range []string{realCfgA4sx, realStateA4sx} {
			if err := pf.MkdirAllPrivate(d); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(realCfgA4sx, cli.CfgDir()); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if err := os.Symlink(realStateA4sx, cli.StateA4sx()); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		isl, err := ResolveDefaultIsland("")
		if os.Geteuid() == 0 { // for root no linked folder is allowed (checkAncestorDirLinks), whoever made it
			if err == nil {
				t.Fatalf("ResolveDefaultIsland as root went through a linked CfgDir: %q", isl)
			}
			if ov, err := SetupOverlayForCell("linkedcell", "Iaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "abcd1234", cwd, ""); err == nil {
				t.Fatalf("SetupOverlayForCell as root went through a linked StateA4sx: %+v", ov)
			}
			for _, d := range []string{realCfgA4sx, realStateA4sx} {
				if es, err := os.ReadDir(d); err != nil || len(es) != 0 {
					t.Fatalf("something was written behind the link: %v %v", es, err)
				}
			}
			return
		}
		if err != nil || !regexp.MustCompile(`^isl-[a-z0-9]{6}$`).MatchString(isl) {
			t.Fatalf("ResolveDefaultIsland through user-owned linked CfgDir failed: (%q, %v)", isl, err)
		}
		ov, err := SetupOverlayForCell("linkedcell", "Iaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "abcd1234", cwd, "")
		if err != nil || ov.Overlay == "" {
			t.Fatalf("SetupOverlayForCell through user-owned linked StateA4sx failed: (%+v, %v)", ov, err)
		}
	})

	t.Run("windows_python_created_default_island_interop", func(t *testing.T) {
		if !cli.Win() {
			t.Skip("Windows Python-created default-island interop check")
		}
		setupIsolatedLaunchHome(t)
		pyBin := findPython(t)
		// Match Python's _mesh_secure_tree(CFG_DIR, "mesh") + _mesh_open_tmp (os.open inside private dir).
		meshDir := filepath.Join(cli.CfgDir(), "mesh")
		if err := pf.MkdirAllPrivate(meshDir); err != nil {
			t.Fatal(err)
		}
		wantIsl := "isl-py1234"
		p := filepath.Join(meshDir, "default-island")
		pyCmd := exec.Command(pyBin, "-c", `import os, sys; p, v = sys.argv[1], sys.argv[2]; fd = os.open(p, os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_BINARY",0), 0o600); os.write(fd, (v+"\n").encode()); os.close(fd)`, p, wantIsl)
		if out, err := pyCmd.CombinedOutput(); err != nil {
			t.Fatalf("python default-island creation failed: %v\n%s", err, string(out))
		}
		got, err := ResolveDefaultIsland("")
		if err != nil || got != wantIsl {
			t.Fatalf("Go ResolveDefaultIsland failed to read Windows Python-created default-island: got=(%q, %v), want=(%q, nil)", got, err, wantIsl)
		}
	})

	t.Run("concurrent_startup_converges", func(t *testing.T) {
		setupIsolatedLaunchHome(t)
		const workers = 6
		start := make(chan struct{})
		results := make([]string, workers)
		errs := make([]error, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				results[idx], errs[idx] = ResolveDefaultIsland("")
			}(i)
		}
		close(start)
		wg.Wait()
		for i := 0; i < workers; i++ {
			if errs[i] != nil {
				t.Fatalf("worker %d failed: %v", i, errs[i])
			}
			if !regexp.MustCompile(`^isl-[a-z0-9]{6}$`).MatchString(results[i]) {
				t.Fatalf("worker %d returned invalid island %q", i, results[i])
			}
			if results[i] != results[0] {
				t.Fatalf("concurrent workers diverged: worker 0=%q vs worker %d=%q", results[0], i, results[i])
			}
		}
		if !cli.Win() {
			fi, err := os.Lstat(filepath.Join(cli.CfgDir(), "mesh", "default-island"))
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("default-island mode = %v err=%v, want 0600", fi.Mode().Perm(), err)
			}
		}
	})
}

// R2 Item 2.2: Identity subprocess timeout and 64 KiB stdout flood cap.
func TestProxyIdentityTimeoutAndFloodCap(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	fake := buildFakeHelper(t)
	setupIsolatedLaunchHome(t)
	stateDir := AgentStateDir("idhard")

	t.Run("hanging_proxy_times_out", func(t *testing.T) {
		start := time.Now()
		_, _, err := proxyIdentityWithTimeout(fake, "idhard", "isl-ab12cd", stateDir, append(os.Environ(), "FAKE_IDENTITY_MODE=hang"), 250*time.Millisecond)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatalf("expected hanging identity subprocess to time out")
		}
		if elapsed > 5*time.Second {
			t.Fatalf("identity timeout took too long: %v", elapsed)
		}
	})

	t.Run("flood_2mb_output_capped_and_refused", func(t *testing.T) {
		start := time.Now()
		_, _, err := proxyIdentityWithTimeout(fake, "idhard", "isl-ab12cd", stateDir, append(os.Environ(), "FAKE_IDENTITY_MODE=flood"), 5*time.Second)
		elapsed := time.Since(start)
		if err == nil || !strings.Contains(err.Error(), cli.IdentityReplyUnreadableText) {
			t.Fatalf("expected oversized 2MB identity output to fail closed with unreadable reply, got %v", err)
		}
		if elapsed > 5*time.Second {
			t.Fatalf("flood identity cap took too long: %v", elapsed)
		}
	})

	t.Run("grandchild_wait_delay", func(t *testing.T) {
		pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
		t.Cleanup(func() {
			if raw, err := os.ReadFile(pidFile); err == nil {
				if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 0 {
					if p, err := os.FindProcess(pid); err == nil {
						_ = p.Kill()
						time.Sleep(100 * time.Millisecond)
					}
				}
			}
		})
		start := time.Now()
		_, _, err := proxyIdentityWithTimeout(fake, "idhard", "isl-ab12cd", stateDir,
			append(os.Environ(), "FAKE_IDENTITY_MODE=grandchild", "FAKE_GRANDCHILD_PID_FILE="+pidFile), 10*time.Second)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatalf("expected proxyIdentityWithTimeout to fail closed via WaitDelay when grandchild holds pipes open")
		}
		if elapsed > 3*time.Second {
			t.Fatalf("proxyIdentityWithTimeout hung instead of firing WaitDelay: elapsed=%v", elapsed)
		}
	})
}

// R2 Item 2.3: Registry URL validation for loopback vs remote and rejection of odd/malicious bases.
func TestResolveMeshRegistryURLValidation(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	setupIsolatedLaunchHome(t)

	validCases := []struct {
		raw, want string
	}{
		{"reg.example", "https://reg.example"},
		{"reg.example:8443", "https://reg.example:8443"},
		{"https://reg.example", "https://reg.example"},
		{"127.0.0.1:9", "http://127.0.0.1:9"},
		{"[::1]:8443", "http://[::1]:8443"},
		{"localhost:8080", "http://localhost:8080"},
		{"LOCALHOST:8080", "http://LOCALHOST:8080"},
		{"localhost.evil.example", "https://localhost.evil.example"},
		{"127.0.0.2:9", "https://127.0.0.2:9"},
	}
	for _, tc := range validCases {
		got, err := validateMeshRegistryBase(tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("validateMeshRegistryBase(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
		}
	}

	badCases := []string{
		"",
		" reg.example",
		"reg.example ",
		"reg .example",
		"reg.example\r\n",
		"reg.example\x00",
		"user@reg.example",
		"user:pass@reg.example",
		"reg.example/api/v1",
		"https://reg.example/api",
		"reg.example?foo=bar",
		"reg.example#frag",
		"ftp://reg.example",
		"reg..example",
		"-bad.example",
	}
	for _, raw := range badCases {
		if got, err := validateMeshRegistryBase(raw); err == nil {
			t.Fatalf("expected validateMeshRegistryBase(%q) to fail closed, got %q", raw, got)
		}
	}

	// Stored cell with malicious base in sidecar fails closed in ResolveMeshRegistryURL & RunWithDeps.
	badCell := writeStoredCellFixture(t, "msh_badbase1", "badbasecell", "ins_badbase01", "user@evil.example/path?q=1", "a4sx_mcl_0123456789abcdef0123456789abcdef")
	if got, err := ResolveMeshRegistryURL(&badCell); err == nil {
		t.Fatalf("expected ResolveMeshRegistryURL to reject malicious sidecar base, got %q", got)
	}
	var outBuf, errBuf bytes.Buffer
	rc := RunWithDeps([]string{"--cell", "badbasecell", "--local-login", "--mesh-reduced-isolation"}, cli.Streams{Out: &outBuf, Err: &errBuf}, Deps{
		SkipProxy: true,
		Cwd:       t.TempDir(),
	})
	if rc == 0 {
		t.Fatalf("expected RunWithDeps to fail closed on malicious cell registry base")
	}
}

// R2 Item 2.4: Mismatched legacy ins_... markers and mismatched real aid markers cannot take over
// an existing cell overlay (same-name/same-aid cross-mesh isolation is tracked separately).
func TestTwoMeshSameCellNameOverlayOwnership(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	_, _, cwd := setupIsolatedLaunchHome(t)

	const (
		sharedName = "twin"
		iidMeshA   = "ins_11111111111111111111111111111111"
		iidMeshB   = "ins_22222222222222222222222222222222"
		aidMeshA   = "I1111111111111111111111111111111111111111111"
		shortMeshA = "1111aaaa"
		aidMeshB   = "I2222222222222222222222222222222222222222222"
		shortMeshB = "2222bbbb"
	)

	ovDir := filepath.Join(cli.StateHome(), cli.BrandSlug, "harness", sharedName, "claude")
	if err := pf.SecureDir(ovDir, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	markPath := filepath.Join(ovDir, OverlayMarker)

	// Case 1: Cell A has a legacy ins_... marker; Cell B (same name, different mesh/IID) MUST be refused.
	if err := cli.WritePrivate(markPath, []byte(iidMeshA+"\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := SetupOverlayForCell(sharedName, aidMeshB, shortMeshB, cwd, iidMeshB); err == nil || !strings.Contains(err.Error(), "another agent identity") {
		t.Fatalf("cell B took over cell A's legacy overlay: err=%v", err)
	}
	if b, _ := os.ReadFile(markPath); strings.TrimSpace(string(b)) != iidMeshA {
		t.Fatalf("cell A's legacy marker altered by cell B refusal: %q", string(b))
	}

	// Case 2: Cell A migrates its own overlay to aidMeshA; Cell B MUST STILL be refused.
	if _, err := SetupOverlayForCell(sharedName, aidMeshA, shortMeshA, cwd, iidMeshA); err != nil {
		t.Fatalf("cell A own migration failed: %v", err)
	}
	if _, err := SetupOverlayForCell(sharedName, aidMeshB, shortMeshB, cwd, iidMeshB); err == nil || !strings.Contains(err.Error(), "another agent identity") {
		t.Fatalf("cell B took over cell A's migrated overlay: err=%v", err)
	}
	if b, _ := os.ReadFile(markPath); strings.TrimSpace(string(b)) != aidMeshA {
		t.Fatalf("cell A's aid marker altered by cell B refusal: %q", string(b))
	}
}

// R2 Item 2.5: Verify launched session deny rules (ProtectedPaths + MeshReadDenied + RenderSettings)
// cover <state>/a4sx/keys, <CfgDir>/mesh/default-island, <state>/a4sx/agents, cell-consent.json,
// and overlay guarded files without touching paths.go.
func TestLaunchedSessionDenyRulesCoverKeysIslandAndOverlay(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CfgDir())
	_, _, cwd := setupIsolatedLaunchHome(t)

	overlay := filepath.Join(cli.StateHome(), cli.BrandSlug, "harness", "denycell", "claude")
	if err := pf.SecureDir(overlay, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	isl, err := ResolveDefaultIsland("")
	if err != nil {
		t.Fatal(err)
	}
	obj, err := RenderSettings(SettingsOptions{
		Overlay: overlay,
		Name:    "denycell",
		Island:  isl,
		Port:    43210,
		Secret:  "test-secret-1234",
		Cwd:     cwd,
		Sandbox: true,
		Mesh:    true,
	})
	if err != nil {
		t.Fatalf("RenderSettings: %v", err)
	}
	var doc struct {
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
	if err := json.Unmarshal([]byte(FormatSettingsJSON(obj)), &doc); err != nil {
		t.Fatal(err)
	}

	covers := func(list []string, target string) bool {
		forms := PathForms(target)
		for _, tf := range forms {
			for _, d := range list {
				dd := strings.TrimRight(d, "/")
				if tf == dd || strings.HasPrefix(tf, dd+"/") {
					return true
				}
			}
		}
		return false
	}
	denyToolCovers := func(tool, target string) bool {
		forms := PathForms(target)
		for _, tf := range forms {
			for _, rule := range doc.Permissions.Deny {
				if !strings.HasPrefix(rule, tool+"(/") || !strings.HasSuffix(rule, ")") {
					continue
				}
				inner := strings.TrimSuffix(strings.TrimPrefix(rule, tool+"(/"), ")")
				if strings.HasSuffix(inner, "/**") {
					base := strings.TrimSuffix(inner, "/**")
					if tf == base || strings.HasPrefix(tf, base+"/") {
						return true
					}
				} else if tf == inner {
					return true
				}
			}
		}
		return false
	}

	keysDir := filepath.Join(cli.StateA4sx(), "keys")
	defaultIslandFile := filepath.Join(cli.CfgDir(), "mesh", "default-island")
	identityFile := filepath.Join(cli.StateA4sx(), "agents", "denycell", "identity.json")
	consentFile := filepath.Join(cli.StateA4sx(), CellConsentFile)
	overlayMark := filepath.Join(overlay, OverlayMarker)
	settingsFile := filepath.Join(overlay, SettingsFile)

	// Write protection (Edit deny + sandbox denyWrite) must cover keys, default-island, agents, consent, and overlay files.
	for _, p := range []string{keysDir, defaultIslandFile, identityFile, consentFile, overlayMark, settingsFile} {
		if !denyToolCovers("Edit", p) {
			t.Errorf("permissions.deny Edit does not cover %s", p)
		}
		if !covers(doc.Sandbox.Filesystem.DenyWrite, p) {
			t.Errorf("sandbox.filesystem.denyWrite does not cover %s", p)
		}
	}
	// Read protection (Read deny + sandbox denyRead) must cover keys and agents state/identity.
	for _, p := range []string{keysDir, identityFile} {
		if !denyToolCovers("Read", p) {
			t.Errorf("permissions.deny Read does not cover %s", p)
		}
		if !covers(doc.Sandbox.Filesystem.DenyRead, p) {
			t.Errorf("sandbox.filesystem.denyRead does not cover %s", p)
		}
	}
}
