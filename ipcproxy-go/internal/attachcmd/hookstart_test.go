package attachcmd

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// #3342 B1/B2: the plugin's hook start goes through startProxy. The registry the proxy gets is the cell's stored
// base, else the saved/env base, else PublicDomain: never another host.
func TestStartForHookStartsThroughTheAttachPath(t *testing.T) {
	for _, tc := range []struct {
		name, env, lib, want string
		hasBase              bool
	}{
		{name: "cell base", hasBase: true, want: "http://127.0.0.1:1"},
		{name: "no base anywhere", want: "https://" + cli.PublicDomain},
		{name: "env base", env: "staging.example", want: "https://staging.example"},
		{name: "saved base", lib: `{"base": "staging.example"}`, want: "https://staging.example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStartFix(t, "{}")
			for _, k := range []string{"A4SX_BASE", "AGENT_MDX_BASE"} {
				t.Setenv(k, "")
				os.Unsetenv(k)
			}
			if tc.env != "" {
				t.Setenv("A4SX_BASE", tc.env)
			}
			if tc.lib != "" {
				_ = os.MkdirAll(cli.CfgDir(), 0o700)
				_ = os.WriteFile(cli.LibFile(), []byte(tc.lib), 0o600)
			}
			c := f.cell
			if !tc.hasBase {
				c.Base, c.HasBase = "", false
			}
			old := hookEntry
			hookEntry = func(iid string) *cli.Cell {
				if iid != testIID {
					return nil
				}
				return &c
			}
			defer func() { hookEntry = old }()
			StartForHook(testIID)
			if ccattach.ProxyState(testIID) == nil {
				t.Fatalf("no proxy started; why %q", last.Why)
			}
			got, _ := os.ReadFile(filepath.Join(f.out, "registry.txt"))
			if string(got) != tc.want {
				t.Fatalf("--mesh-registry %q, want %q", got, tc.want)
			}
		})
	}
}

// A cell `mesh cell stop` stopped stays stopped, and an unknown instance id starts nothing (amdx's _cca_start_proxy).
func TestStartForHookLeavesAStoppedOrUnknownCell(t *testing.T) {
	f := newStartFix(t, "{}")
	looked := 0
	old := hookEntry
	hookEntry = func(string) *cli.Cell { looked++; c := f.cell; return &c }
	defer func() { hookEntry = old }()
	last = lastStart{Why: "an earlier start's reason"} // StartFailed is about this start only
	ccattach.StopMark(testIID, true)
	StartForHook(testIID)
	if StartFailed() {
		t.Fatal("an earlier start's reason counts for a start that didn't happen")
	}
	if looked != 0 || ccattach.ProxyState(testIID) != nil {
		t.Fatalf("a stopped cell was started (looked %d)", looked)
	}
	ccattach.StopMark(testIID, false)
	hookEntry = func(string) *cli.Cell { return nil }
	StartForHook(testIID)
	StartForHook("not-an-iid")
	if ccattach.ProxyState(testIID) != nil {
		t.Fatal("an unknown cell was started")
	}
}

func TestStartForHookAgyAndStartProxyHarness(t *testing.T) {
	// 1. Default StartForHook preserves claude-attach.
	t.Run("default_claude_attach", func(t *testing.T) {
		f := newStartFix(t, "{}")
		c := f.cell
		old := hookEntry
		hookEntry = func(iid string) *cli.Cell {
			if iid == testIID {
				return &c
			}
			return nil
		}
		defer func() { hookEntry = old }()
		StartForHook(testIID)
		st := ccattach.ProxyState(testIID)
		if st == nil {
			t.Fatalf("no proxy started; why %q", last.Why)
		}
		got, _ := os.ReadFile(filepath.Join(f.out, "harness.txt"))
		if string(got) != cli.CellAttachHarness {
			t.Fatalf("--harness-kind %q, want %q", got, cli.CellAttachHarness)
		}
		if v, _ := st.Get("agy_attach"); v == true {
			t.Fatalf("claude-attach state must not have agy_attach=true: %v", st)
		}
	})

	// 2. StartForHookAgy passes --harness-kind agy-attach, respects StopMark, and refuses non-agy cells (F1).
	t.Run("agy_attach_and_stop_mark", func(t *testing.T) {
		f := newStartFix(t, "{}")
		c := f.cell
		old := hookEntry
		hookEntry = func(iid string) *cli.Cell {
			if iid == testIID {
				return &c
			}
			return nil
		}
		defer func() { hookEntry = old }()
		// F1: without an agy-attach binding or agy_attach=true cell state, StartForHookAgy MUST refuse.
		StartForHookAgy("", testIID)
		if ccattach.ProxyState(testIID) != nil {
			t.Fatal("F1 violation: StartForHookAgy started a non-agy stored cell")
		}
		// Seed a claude-attach binding: StartForHookAgy MUST still refuse.
		if _, err := ccattach.Bind("conv-cc-only", ccattach.Entry{
			Name: "bob", InstanceID: testIID, MeshID: hookMeshID, MeshName: "gotest-isl", Harness: cli.CellAttachHarness,
		}, "", nil, nil); err != nil {
			t.Fatal(err)
		}
		StartForHookAgy("", testIID)
		if ccattach.ProxyState(testIID) != nil {
			t.Fatal("F1 violation: StartForHookAgy started a claude-attach bound cell")
		}
		// Seed an agy-attach binding: now StopMark and normal start apply.
		if _, err := ccattach.Bind("0f6b2c1e-1111-4222-8333-944455556601", ccattach.Entry{
			Name: "bob", InstanceID: testIID, MeshID: hookMeshID, MeshName: "gotest-isl", Harness: cli.AgyAttachHarness,
		}, "", nil, nil); err != nil {
			t.Fatal(err)
		}
		ccattach.StopMark(testIID, true)
		StartForHookAgy("", testIID)
		if ccattach.ProxyState(testIID) != nil {
			t.Fatal("stopped cell was started by StartForHookAgy")
		}
		ccattach.StopMark(testIID, false)
		StartForHookAgy("", testIID)
		st := ccattach.ProxyState(testIID)
		if st == nil {
			t.Fatalf("no agy-attach proxy started; why %q", last.Why)
		}
		got, _ := os.ReadFile(filepath.Join(f.out, "harness.txt"))
		if string(got) != cli.AgyAttachHarness {
			t.Fatalf("--harness-kind %q, want %q", got, cli.AgyAttachHarness)
		}
		if v, _ := st.Get("agy_attach"); v != true {
			t.Fatalf("agy-attach state missing agy_attach=true: %v", st)
		}
		// Calling startProxyHarness again with agy-attach is idempotent (same PID).
		pid1, _ := intOf(mustGet(st, "pid"))
		pid2, ok, _ := startProxyHarness(cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}, c, cli.AgyAttachHarness)
		if !ok || pid2 != pid1 {
			t.Fatalf("startProxyHarness idempotency failed: pid1=%d pid2=%d ok=%v", pid1, pid2, ok)
		}
	})

	// 3. S1 (r2): StartForHookAgy refuses to spawn a second proxy when attachDir differs from ccattach.Root()
	// (preventing split attach dirs from running duplicate proxies or bypassing mesh cell stop's stop mark).
	t.Run("agy_mismatched_attach_dir_skipped", func(t *testing.T) {
		f := newStartFix(t, "{}")
		c := f.cell
		old := hookEntry
		hookEntry = func(iid string) *cli.Cell {
			if iid == testIID {
				return &c
			}
			return nil
		}
		defer func() { hookEntry = old }()
		otherDir := filepath.Join(filepath.Dir(f.out), "ca")
		if err := os.MkdirAll(otherDir, 0o700); err != nil {
			t.Fatal(err)
		}
		StartForHookAgy(otherDir, testIID)
		if ccattach.ProxyStateInDir(otherDir, testIID) != nil || ccattach.ProxyState(testIID) != nil {
			t.Fatal("S1 violation: StartForHookAgy started a proxy for a mismatched attachDir")
		}
		if _, err := ccattach.Bind("0f6b2c1e-1111-4222-8333-944455556601", ccattach.Entry{
			Name: "bob", InstanceID: testIID, MeshID: hookMeshID, MeshName: "gotest-isl", Harness: cli.AgyAttachHarness,
		}, "", nil, nil); err != nil {
			t.Fatal(err)
		}
		// Matching ccattach.Root() respects StopMark (kills M12) and starts when not stopped.
		ccattach.StopMark(testIID, true)
		StartForHookAgy(ccattach.Root(), testIID)
		if ccattach.ProxyState(testIID) != nil {
			t.Fatal("M12 violation: StartForHookAgy(ccattach.Root()) ignored StopMark")
		}
		ccattach.StopMark(testIID, false)
		StartForHookAgy(ccattach.Root(), testIID)
		if ccattach.ProxyState(testIID) == nil {
			t.Fatalf("StartForHookAgy(ccattach.Root()) failed to start: why=%q", last.Why)
		}
	})
}

// B1 (§41.J.1): Cross-harness proxy protection in BOTH directions — never kill another harness's live proxy.
func TestCrossHarnessNeverReplacesLiveProxy(t *testing.T) {
	t.Run("live_agy_kept_by_claude_startProxy", func(t *testing.T) {
		f := newStartFix(t, "{}")
		c := f.cell
		pidAgy, ok, _ := startProxyHarness(cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}, c, cli.AgyAttachHarness)
		if !ok || pidAgy <= 0 {
			t.Fatalf("failed to start agy proxy: why=%q", last.Why)
		}
		stBefore := ccattach.ProxyState(testIID)
		if foreign(stBefore, testIID) {
			t.Fatal("B1 violation: same-build agy proxy must not be marked foreign for claude-attach")
		}
		pidCC, okCC, _ := startProxy(cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}, c)
		if !okCC || pidCC != pidAgy {
			t.Fatalf("B1 violation: claude startProxy replaced live agy proxy: before=%d after=%d ok=%v", pidAgy, pidCC, okCC)
		}
		stAfter := ccattach.ProxyState(testIID)
		afterPID, _ := intOf(mustGet(stAfter, "pid"))
		if afterPID != pidAgy {
			t.Fatalf("B1 violation: live agy proxy PID changed: before=%d after=%d", pidAgy, afterPID)
		}
	})

	t.Run("live_claude_kept_by_agy_startProxyHarness_and_StartForHookAgy", func(t *testing.T) {
		f := newStartFix(t, "{}")
		c := f.cell
		old := hookEntry
		hookEntry = func(iid string) *cli.Cell {
			if iid == testIID {
				return &c
			}
			return nil
		}
		defer func() { hookEntry = old }()
		pidCC, ok, _ := startProxy(cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}, c)
		if !ok || pidCC <= 0 {
			t.Fatalf("failed to start claude proxy: why=%q", last.Why)
		}
		StartForHookAgy("", testIID)
		stAfterHook := ccattach.ProxyState(testIID)
		if gotPID, _ := intOf(mustGet(stAfterHook, "pid")); gotPID != pidCC {
			t.Fatalf("B1 violation: StartForHookAgy replaced live claude proxy: before=%d after=%d", pidCC, gotPID)
		}
		pidAgy, okAgy, _ := startProxyHarness(cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}, c, cli.AgyAttachHarness)
		if !okAgy || pidAgy != pidCC {
			t.Fatalf("B1 violation: startProxyHarness(agy) replaced live claude proxy: before=%d after=%d ok=%v", pidCC, pidAgy, okAgy)
		}
	})

	t.Run("foreign_build_other_harness_proxy_kept_both_directions_kills_M1", func(t *testing.T) {
		// M1: even when the live proxy is a FOREIGN build (impl="py"), the opposite harness MUST keep it alive.
		f := newStartFix(t, "{}")
		d, err := ccattach.Dir()
		if err != nil {
			t.Fatal(err)
		}
		// (a) Foreign-build agy proxy live -> claude startProxy MUST keep it (not replace).
		pidOldAgy := startForeignSleeperHarness(t, d, testIID, "py", cli.AgyAttachHarness, true)
		gotPID, ok, _ := startProxy(cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}, f.cell)
		if !ok || gotPID != pidOldAgy {
			t.Fatalf("M1 violation: claude startProxy replaced foreign-build agy proxy: want=%d got=%d ok=%v", pidOldAgy, gotPID, ok)
		}
		if st := ccattach.ProxyState(testIID); st == nil {
			t.Fatal("M1 violation: foreign-build agy proxy died after claude startProxy")
		} else if pidNow, _ := intOf(mustGet(st, "pid")); pidNow != pidOldAgy {
			t.Fatalf("M1 violation: agy proxy PID changed: want=%d got=%d", pidOldAgy, pidNow)
		}
		// (b) Foreign-build claude proxy live -> agy startProxyHarness MUST keep it (not replace).
		pidOldCC := startForeignSleeperHarness(t, d, testIID, "py", cli.CellAttachHarness, false)
		gotPID2, ok2, _ := startProxyHarness(cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}, f.cell, cli.AgyAttachHarness)
		if !ok2 || gotPID2 != pidOldCC {
			t.Fatalf("M1 violation: agy startProxyHarness replaced foreign-build claude proxy: want=%d got=%d ok=%v", pidOldCC, gotPID2, ok2)
		}
		if st := ccattach.ProxyState(testIID); st == nil {
			t.Fatal("M1 violation: foreign-build claude proxy died after agy startProxyHarness")
		} else if pidNow, _ := intOf(mustGet(st, "pid")); pidNow != pidOldCC {
			t.Fatalf("M1 violation: claude proxy PID changed: want=%d got=%d", pidOldCC, pidNow)
		}
	})

	t.Run("agy_attach_refuses_when_claude_proxy_is_live", func(t *testing.T) {
		f := newStartFix(t, "{}")
		seedStoredCell(t, f)
		pidCC, ok, _ := startProxy(cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}, f.cell)
		if !ok || pidCC <= 0 {
			t.Fatalf("failed to start claude proxy: why=%q", last.Why)
		}
		var out, errOut bytes.Buffer
		rc := RunAgyAttach([]string{"--cell", "bob", "--conversation", "0f6b2c1e-1111-4222-8333-944455556601", "--json"}, &out, &errOut)
		if rc != 1 {
			t.Fatalf("expected RunAgyAttach refusal when claude proxy is live, got rc=%d out=%s", rc, out.String())
		}
		if !strings.Contains(out.String(), "live proxy for another harness") {
			t.Fatalf("expected other-harness refusal text, got %s", out.String())
		}
		// Claude proxy MUST still be untouched at the same PID.
		st := ccattach.ProxyState(testIID)
		if gotPID, _ := intOf(mustGet(st, "pid")); gotPID != pidCC {
			t.Fatalf("RunAgyAttach killed live claude proxy: before=%d after=%d", pidCC, gotPID)
		}
		// And binding must have been undone cleanly.
		if sid, _ := latestBound(testIID); sid != "" {
			t.Fatalf("failed RunAgyAttach left stale binding %q", sid)
		}
	})
}

// S1: Probe-before-stop must require agy_attach capability when starting agy-attach.
func TestAgyProbeRefusesProxyWithoutAgyAttachCapability(t *testing.T) {
	f := newStartFix(t, "{}")
	t.Setenv("FAKE_CAPS_OMIT", "agy_attach")
	proxyCaps = map[string]cli.Obj{}
	_, ok, _ := startProxyHarness(cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}, f.cell, cli.AgyAttachHarness)
	if ok {
		t.Fatal("S1 violation: startProxyHarness succeeded despite missing agy_attach capability")
	}
	if !last.Old || !strings.Contains(last.Why, "too old for Antigravity") {
		t.Fatalf("expected agy-old refusal, got old=%v why=%q", last.Old, last.Why)
	}
	// Ensure a foreign live agy proxy is NOT stopped when the new binary lacks agy_attach.
	d, _ := ccattach.Dir()
	pid := startForeignSleeper(t, d, testIID, "py", true)
	var errOut bytes.Buffer
	gotPID, ok, _ := startProxyHarness(cli.Streams{Out: &bytes.Buffer{}, Err: &errOut}, f.cell, cli.AgyAttachHarness)
	if !ok || gotPID != pid {
		t.Fatalf("S1 violation: foreign agy proxy stopped despite probe failure: want=%d got=%d ok=%v err=%q", pid, gotPID, ok, errOut.String())
	}
	if ccattach.ProxyState(testIID) == nil {
		t.Fatal("S1 violation: foreign agy proxy died after probe refusal")
	}
}

// S4: restart() reads harness from bindings.json even when proxy is completely down.
func TestRestartPicksAgyHarnessFromBindingWhenProxyDown(t *testing.T) {
	f := newStartFix(t, "{}")
	seedStoredCell(t, f)
	const conv = "0f6b2c1e-1111-4222-8333-944455556601"
	if _, err := ccattach.Bind(conv, ccattach.Entry{
		Name: "bob", InstanceID: testIID, MeshID: hookMeshID, MeshName: "gotest-isl", Harness: cli.AgyAttachHarness,
	}, "", nil, nil); err != nil {
		t.Fatal(err)
	}
	// Proxy is NOT running (ProxyState == nil).
	if ccattach.ProxyState(testIID) != nil {
		t.Fatal("expected proxy to be down initially")
	}
	var out, errOut bytes.Buffer
	c := &ctx{s: cli.Streams{Out: &out, Err: &errOut}, json: true}
	rc, done, err := c.restart("bob", nil)
	if err != nil || !done || rc != 0 {
		t.Fatalf("restart failed: rc=%d done=%v err=%v out=%s errOut=%s", rc, done, err, out.String(), errOut.String())
	}
	gotHarness, _ := os.ReadFile(filepath.Join(f.out, "harness.txt"))
	if string(gotHarness) != cli.AgyAttachHarness {
		t.Fatalf("S4 violation: restart used --harness-kind %q, want %q", gotHarness, cli.AgyAttachHarness)
	}
	if strings.Contains(out.String(), "Claude Code") || strings.Contains(out.String(), `"plugin"`) || strings.Contains(out.String(), `"day0_watch_command"`) {
		t.Fatalf("S3 violation: agy restart emitted Claude Code fields/text: %s", out.String())
	}
	if !strings.Contains(out.String(), `"harness": "agy-attach"`) || !strings.Contains(out.String(), "for Antigravity") {
		t.Fatalf("S3: expected Antigravity restart response, got %s", out.String())
	}

	// #3389 N1 (M9): unrecognized harness value in bindings.json must normalize to claude-attach.
	if _, err := ccattach.Bind("conv-bogus-harness", ccattach.Entry{
		Name: "bob", InstanceID: testIID, MeshID: hookMeshID, MeshName: "gotest-isl", Harness: "bogus-harness",
	}, "", nil, nil); err != nil {
		t.Fatal(err)
	}
	if sid, h := latestBound(testIID); sid != "conv-bogus-harness" || h != cli.CellAttachHarness {
		t.Fatalf("M9 violation: unrecognized binding harness returned (%q, %q), want %q", sid, h, cli.CellAttachHarness)
	}
}

// S5 (M3, M6) + B1 (d): RunningCells marks agy-attach with HarnessKind="agy-attach" & Attached=false,
// and runAgy refuses a cell running unattached (launched).
func TestRunningCellsAndUnattachedRefusalForAgy(t *testing.T) {
	t.Run("normalizeHarness_allowlist_N4", func(t *testing.T) {
		if h, err := normalizeHarness(""); err != nil || h != cli.CellAttachHarness {
			t.Fatalf("empty harness: got (%q, %v)", h, err)
		}
		if h, err := normalizeHarness(cli.AgyAttachHarness); err != nil || h != cli.AgyAttachHarness {
			t.Fatalf("agy harness: got (%q, %v)", h, err)
		}
		if h, disp, err := normalizeHarnessSpec("opencode"); err != nil || h != "mcp-attach" || disp != "opencode" {
			t.Fatalf("opencode harness: got (%q, %q, %v)", h, disp, err)
		}
		if h, disp, err := normalizeHarnessSpec("mcp-attach"); err != nil || h != "mcp-attach" || disp != "" {
			t.Fatalf("mcp-attach harness: got (%q, %q, %v)", h, disp, err)
		}
		if _, err := normalizeHarness("evil-harness"); err == nil {
			t.Fatal("N4 violation: normalizeHarness accepted unknown harness")
		}
	})

	t.Run("running_cells_agy_vs_launched_and_runAgy_refusal", func(t *testing.T) {
		f := newStartFix(t, "{}")
		seedStoredCell(t, f)
		// Configure an island and point the island registry at a private temp folder.
		islDir := filepath.Join(cli.CfgDir(), "mesh")
		if err := cli.EnsurePrivateDir(islDir, cli.CfgDir()); err != nil {
			t.Fatal(err)
		}
		if err := cli.WritePrivate(filepath.Join(islDir, "default-island"), []byte("gotest-isl\n")); err != nil {
			t.Fatal(err)
		}
		regDir, _ := pf.DefaultRegistry("gotest-isl")
		if err := cli.EnsurePrivateDir(regDir, filepath.Dir(regDir)); err != nil {
			t.Fatal(err)
		}
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		// (a) Live agy-attach proxy in island registry: HarnessKind == "agy-attach", Attached == false, Why == "".
		agyCmd := exec.Command(exe, "--mesh-cell", testIID, "--harness-kind", cli.AgyAttachHarness)
		agyCmd.Env = append(os.Environ(), helperEnv+"=sleep")
		if err := agyCmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = agyCmd.Process.Kill()
			_ = agyCmd.Wait()
		})
		testiso.WaitCmdline(t, agyCmd.Process.Pid, "")
		agyProc := cli.Proc(agyCmd.Process.Pid)
		if agyProc == nil {
			t.Fatal("could not inspect agy sleeper process")
		}
		regFile := filepath.Join(regDir, "bob.json")
		writeReg := func(pid int, start string) {
			raw := `{"pid":` + itoa(pid) + `,"proc_start":"` + start + `","name":"bob"}`
			if err := cli.WritePrivate(regFile, []byte(raw)); err != nil {
				t.Fatal(err)
			}
		}
		writeReg(agyCmd.Process.Pid, agyProc.Start)
		rows := cli.RunningCells()
		if len(rows) != 1 || rows[0].InstanceID != testIID || rows[0].HarnessKind != cli.AgyAttachHarness || rows[0].Attached || rows[0].Why != "" {
			t.Fatalf("B1(d)/M3: unexpected RunningCells for agy-attach: %+v", rows)
		}

		// (b) Live unattached (launched) proxy in island registry: runAgy MUST refuse with RunningElsewhere (kills M6).
		unattCmd := exec.Command(exe, "--mesh-cell", testIID)
		unattCmd.Env = append(os.Environ(), helperEnv+"=sleep")
		if err := unattCmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = unattCmd.Process.Kill()
			_ = unattCmd.Wait()
		})
		testiso.WaitCmdline(t, unattCmd.Process.Pid, "")
		unattProc := cli.Proc(unattCmd.Process.Pid)
		if unattProc == nil {
			t.Fatal("could not inspect unattached sleeper process")
		}
		writeReg(unattCmd.Process.Pid, unattProc.Start)
		var out, errOut bytes.Buffer
		rc := RunAgyAttach([]string{"--cell", "bob", "--conversation", "0f6b2c1e-1111-4222-8333-944455556601", "--json"}, &out, &errOut)
		if rc != 1 || !strings.Contains(out.String(), "running from") {
			t.Fatalf("M6 violation: RunAgyAttach did not refuse unattached launched cell: rc=%d out=%s", rc, out.String())
		}
		// Binding must NOT have been written when refused.
		if sid, _ := latestBound(testIID); sid != "" {
			t.Fatalf("refused RunAgyAttach wrote binding %q", sid)
		}
	})
}

func seedStoredCell(t *testing.T, f *startFix) {
	t.Helper()
	_ = os.Remove(f.key)
	kd := filepath.Join(cli.CellsRoot(), hookMeshID)
	if err := cli.EnsurePrivateDir(kd, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(kd, "bob.key")
	if err := cli.WritePrivate(keyPath, []byte("ge_read_"+strings.Repeat("k", 40)+"\n")); err != nil {
		t.Fatal(err)
	}
	meta := `{"name": "bob", "scopes": ["mesh:join"], "meshes": ["` + hookMeshID + `"], "instance_id": "` + testIID +
		`", "cells": ["` + testIID + `"], "mesh_name": "gotest-isl"}`
	if err := cli.WritePrivate(filepath.Join(kd, "bob.json"), []byte(meta)); err != nil {
		t.Fatal(err)
	}
	f.key = keyPath
	f.cell.Key = keyPath
}

func startForeignSleeper(t *testing.T, attachDir, iid, impl string, agy bool) int {
	return startForeignSleeperHarness(t, attachDir, iid, impl, cli.AgyAttachHarness, agy)
}

func startForeignSleeperHarness(t *testing.T, attachDir, iid, impl, harness string, agy bool) int {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "--mesh-cell", iid, "--harness-kind", harness)
	cmd.Env = append(os.Environ(), helperEnv+"=sleep")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-done
	})
	pid := cmd.Process.Pid
	testiso.WaitCmdline(t, pid, "")
	pf := cli.Proc(pid)
	if pf == nil {
		t.Fatalf("could not read Proc(%d)", pid)
	}
	cellsDir := filepath.Join(attachDir, "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	obj := cli.Obj{
		{K: "v", V: 1}, {K: "pid", V: pid}, {K: "proc_start", V: pf.Start}, {K: "port", V: 12345},
		{K: "token", V: strings.Repeat("a", 64)}, {K: "cell", V: "bob"}, {K: "instance_id", V: iid},
		{K: "impl", V: impl}, {K: "agy_attach", V: agy},
	}
	if err := ccattach.Write(filepath.Join(cellsDir, iid+".json"), obj); err != nil {
		t.Fatal(err)
	}
	return pid
}

func mockVerifiedAgyHost(t *testing.T, h agyplugin.HostIdentity, ok bool) {
	t.Helper()
	prev := resolveVerifiedAgyHost
	resolveVerifiedAgyHost = func() (agyplugin.HostIdentity, bool) { return h, ok }
	t.Cleanup(func() { resolveVerifiedAgyHost = prev })
}

func mockVerifiedAgyHostSelf(t *testing.T) agyplugin.HostIdentity {
	t.Helper()
	pid := os.Getpid()
	start, err := pf.ProcStart(pid)
	if err != nil || start == "" {
		t.Fatalf("ProcStart(self): start=%q err=%v", start, err)
	}
	h := agyplugin.HostIdentity{PID: pid, Start: start}
	mockVerifiedAgyHost(t, h, true)
	return h
}

func TestAgyAttachCLIAndCellAttachHarnessFlag(t *testing.T) {
	mockVerifiedAgyHostSelf(t)
	f := newStartFix(t, "{}")
	seedStoredCell(t, f)

	// 0. S2: agy-plugin attach with NO --conversation and NO prior binding MUST fail and NOT start a proxy.
	var out, errOut bytes.Buffer
	rc := RunAgyAttach([]string{"--cell", "bob", "--json"}, &out, &errOut)
	if rc != 1 {
		t.Fatalf("S2 violation: RunAgyAttach without conversation or binding returned rc=%d out=%s", rc, out.String())
	}
	if !strings.Contains(out.String(), "pass --conversation") {
		t.Fatalf("S2: expected missing-conversation refusal, got %s", out.String())
	}
	if ccattach.ProxyState(testIID) != nil {
		t.Fatal("S2 violation: RunAgyAttach started proxy despite missing conversation")
	}

	// 1. agy-plugin attach --cell bob --conversation <id> --json
	const conv1 = "0f6b2c1e-1111-4222-8333-944455556601"
	out.Reset()
	errOut.Reset()
	rc = RunAgyAttach([]string{"--cell", "bob", "--conversation", conv1, "--json"}, &out, &errOut)
	if rc != 0 {
		t.Fatalf("RunAgyAttach rc=%d out=%q err=%q", rc, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), `"state": "attached"`) || !strings.Contains(out.String(), `"session_id": "`+conv1+`"`) ||
		!strings.Contains(out.String(), `"harness": "agy-attach"`) {
		t.Fatalf("unexpected RunAgyAttach JSON: %s", out.String())
	}
	// S3: MUST NOT contain Claude Code texts, plugin status, or day0_watch_command.
	if strings.Contains(out.String(), "Claude Code") || strings.Contains(out.String(), `"plugin"`) || strings.Contains(out.String(), `"day0_watch_command"`) {
		t.Fatalf("S3 violation: RunAgyAttach emitted Claude Code fields/text: %s", out.String())
	}
	gotHarness, _ := os.ReadFile(filepath.Join(f.out, "harness.txt"))
	if string(gotHarness) != cli.AgyAttachHarness {
		t.Fatalf("RunAgyAttach --harness-kind %q, want %q", gotHarness, cli.AgyAttachHarness)
	}
	if sid, h := latestBound(testIID); sid != conv1 || h != cli.AgyAttachHarness {
		t.Fatalf("expected binding (%q, %q), got (%q, %q)", conv1, cli.AgyAttachHarness, sid, h)
	}

	// 2. cell attach --as bob --harness agy-attach --conversation <id2> --json
	const conv2 = "9ef5cf2a-1111-4222-8333-444455556666"
	out.Reset()
	errOut.Reset()
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{"--as", "bob", "--harness", cli.AgyAttachHarness, "--conversation", conv2, "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("cell attach --harness agy-attach rc=%d err=%v out=%q errOut=%q", rc, err, out.String(), errOut.String())
	}
	if sid, h := latestBound("ins_neverbound"); sid != "" || h != "" {
		t.Fatalf("a cell without a binding: got (%q, %q)", sid, h)
	}
	if sid, h := latestBound(testIID); sid != conv2 || h != cli.AgyAttachHarness {
		t.Fatalf("expected rebound (%q, %q), got (%q, %q)", conv2, cli.AgyAttachHarness, sid, h)
	}

	// 3. Invalid --harness, --conversation, N1 flag combinations, N2 --cell + --as pair fail cleanly.
	for _, tc := range []struct {
		name string
		argv []string
		want string
	}{
		{"bad_harness", []string{"--as", "bob", "--harness", "bogus", "--json"}, "claude-attach or agy-attach"},
		{"conv_without_harness_N1", []string{"--as", "bob", "--conversation", conv1, "--json"}, "--harness agy-attach"},
		{"conv_with_claude_harness_N1", []string{"--as", "bob", "--harness", "claude-attach", "--conversation", conv1, "--json"}, "--harness agy-attach"},
		{"agy_with_join_and_mesh", []string{"--as", "bob", "--harness", "agy-attach", "--join", "-", "--mesh", "msh_1234567890abcdef", "--json"}, "--join"},
	} {
		out.Reset()
		errOut.Reset()
		rc, err = Cmd(cli.Streams{Out: &out, Err: &errOut}, tc.argv)
		if err != nil || rc != 1 || !strings.Contains(out.String(), tc.want) {
			t.Fatalf("%s: expected rc=1 with %q, got rc=%d err=%v out=%s", tc.name, tc.want, rc, err, out.String())
		}
	}
	// N2: both --cell and --as refused.
	out.Reset()
	errOut.Reset()
	rc = RunAgyAttach([]string{"--cell", "bob", "--as", "bob", "--conversation", conv1, "--json"}, &out, &errOut)
	if rc != 1 || !strings.Contains(out.String(), "not both") {
		t.Fatalf("N2: expected rc=1 for --cell + --as, got rc=%d out=%s", rc, out.String())
	}
	out.Reset()
	errOut.Reset()
	rc = RunAgyAttach([]string{"--cell", "bob", "--conversation=bad/conv", "--json"}, &out, &errOut)
	if rc != 1 {
		t.Fatalf("bad --conversation expected rc=1, got rc=%d out=%q err=%q", rc, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	rc = RunAgyAttach([]string{"--cell", "bob", "--conversation=-bad-conv", "--json"}, &out, &errOut)
	if rc != 1 {
		t.Fatalf("leading-dash --conversation expected rc=1, got rc=%d out=%q err=%q", rc, out.String(), errOut.String())
	}
}

// Bug 1: `cell attach --harness agy-attach --conversation <id>` must register (host, sid, cwd) in
// sessions.json on Windows so resolveHostBinding and agyEndpoint.identify immediately return bound=true with
// zero manual `hook session-start`.
func TestCellAttachAgyExplicitConversationRegistersHostSession(t *testing.T) {
	origIsWin := isWindows
	isWindows = func() bool { return true }
	t.Cleanup(func() { isWindows = origIsWin })

	f := newStartFix(t, "{}")
	seedStoredCell(t, f)

	host := mockVerifiedAgyHostSelf(t)
	selfPID := host.PID

	const conv = "7cf4bf1f-ec0f-4ed5-943e-5b407f6260e9"
	var out, errOut bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{
		"--as", "bob", "--harness", cli.AgyAttachHarness, "--conversation", conv, "--json",
	})
	if err != nil || rc != 0 {
		t.Fatalf("cell attach --harness agy-attach failed: rc=%d err=%v out=%q errOut=%q", rc, err, out.String(), errOut.String())
	}

	attachDir, err := ccattach.Dir()
	if err != nil {
		t.Fatalf("ccattach.Dir: %v", err)
	}
	gotSID, bd, bound := agyplugin.ResolveHostBinding(attachDir, host)
	if !bound || gotSID != conv || bd["instance_id"] != testIID {
		t.Fatalf("ResolveHostBinding expected (conv=%q, iid=%q, bound=true), got (%q, %v, %v)", conv, testIID, gotSID, bd, bound)
	}
	// Stop the fake helper proxy spawned by Cmd before overwriting cells/<testIID>.json with the real proxy.
	if st := ccattach.ProxyState(testIID); st != nil {
		if fakePID, ok := intOf(mustGet(st, "pid")); ok && fakePID > 0 && fakePID != selfPID {
			if proc, perr := os.FindProcess(fakePID); perr == nil {
				_ = proc.Kill()
				_, _ = proc.Wait()
			}
		}
	}

	// Verify real proxy agyEndpoint.identify (/v1/status via ServeMCP) immediately returns bound=true
	// with zero manual `hook session-start`.
	root, err := os.MkdirTemp("", "agya")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	stateDir, cfgDir, rtDir := filepath.Join(root, "s"), filepath.Join(root, "c"), filepath.Join(root, "r")
	for _, d := range []string{stateDir, cfgDir, rtDir} {
		if err := pf.MkdirAllPrivate(d); err != nil {
			t.Fatal(err)
		}
	}
	identPath := filepath.Join(stateDir, "identity.json")
	ident := proxy.EnsureIdentity(identPath, "bob", "isl")
	aid, _ := ident["aid"].(string)
	if err := os.WriteFile(filepath.Join(cfgDir, proxy.OverlayMarker), []byte(aid+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rtDir, proxy.HrunMarker), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range append(append([]string(nil), testiso.Dirs...), "A4SX_TEST_NO_ANCESTOR_CLAUDE", "A4SX_CLAUDE") {
		t.Setenv(k, os.Getenv(k))
	}
	p := proxy.New(map[string]any{
		"agent":         "bob",
		"island":        "isl",
		"proxy_id":      "p-bob",
		"identity_file": identPath,
		"state_dir":     stateDir,
		"config_dir":    cfgDir,
		"runtime_dir":   rtDir,
		"link_listen":   filepath.Join(root, "l.sock"),
		"harness":       proxy.AgyAttachHarness,
		"attach_dir":    attachDir,
		"attach_cell":   testIID,
	})
	p.StartAgyAttach()

	reqLine := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status","arguments":{}}}` + "\n"
	var mcpOut bytes.Buffer
	if err := agyplugin.ServeMCP(strings.NewReader(reqLine), &mcpOut, agyplugin.MCPOpts{
		AttachDir: attachDir, Host: host, Aliases: true,
	}); err != nil {
		t.Fatalf("ServeMCP: %v", err)
	}
	var rpcResp map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(mcpOut.Bytes()), &rpcResp); err != nil {
		t.Fatalf("bad MCP reply %q: %v", mcpOut.String(), err)
	}
	res, _ := rpcResp["result"].(map[string]any)
	content, _ := res["content"].([]any)
	txt, _ := content[0].(map[string]any)["text"].(string)
	var st map[string]any
	if err := json.Unmarshal([]byte(txt), &st); err != nil {
		t.Fatalf("bad status JSON %q: %v", txt, err)
	}
	if res["isError"] == true || st["bound"] != true || st["agy_attach"] != true || st["conversation_id"] != conv {
		t.Fatalf("expected bound=true from agyEndpoint.identify without manual session-start, got isError=%v body=%v", res["isError"], st)
	}
}

// Cross-OS: `cell attach --harness agy-attach --conversation <id>` registers the verified host
// session on all OSes (not Windows-only) when a verified Antigravity host is present.
func TestCellAttachAgyNonWindowsRegistersVerifiedHost(t *testing.T) {
	origIsWin := isWindows
	isWindows = func() bool { return false }
	t.Cleanup(func() { isWindows = origIsWin })

	f := newStartFix(t, "{}")
	seedStoredCell(t, f)

	host := mockVerifiedAgyHostSelf(t)

	const conv = "6cf4bf1f-ec0f-4ed5-943e-5b407f6260e1"
	var out, errOut bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{
		"--as", "bob", "--harness", cli.AgyAttachHarness, "--conversation", conv, "--json",
	})
	if err != nil || rc != 0 {
		t.Fatalf("cell attach failed: rc=%d err=%v out=%q errOut=%q", rc, err, out.String(), errOut.String())
	}
	attachDir, err := ccattach.Dir()
	if err != nil {
		t.Fatal(err)
	}
	gotSID, bd, bound := agyplugin.ResolveHostBinding(attachDir, host)
	if !bound || gotSID != conv || bd["instance_id"] != testIID {
		t.Fatalf("expected cross-OS verified host registration (conv=%q, iid=%q, bound=true), got (%q, %v, %v)", conv, testIID, gotSID, bd, bound)
	}
}

// PRE-GUIDANCE-PATH-WORKS E2E (§41.J.4 / texts-agy-rebind-2 + B1/B2/N1/N3):
// Post-restart fixture with bindings.json present (persisted conv), a dead prior host in sessions.json,
// and a live agy-attach proxy:
//  1. Harness() is nil (zero presence announced).
//  2. MCP a4sx_mesh_status returns texts-agy-rebind-2 guidance (NOT a4sx_mesh_bind_conversation).
//  3. B1/N3: without a verified Antigravity ancestor (even with A4SX_AGY_HOST_PID set in env!),
//     `cell attach --as bob --harness agy-attach` refuses non-zero (`no_antigravity_host`) and writes nothing.
//  4. With a verified Antigravity ancestor (real ancestor walk), `cell attach --as bob --harness agy-attach`
//     registers the host under attach.lock so Harness()["sessionId"] == persisted conv (never anything else),
//     a4sx_mesh_status returns bound=true & conversation_bound=true & conversation_id=persisted conv, and
//     a4sx_mesh_send_message succeeds.
//  5. B2: a second LIVE Antigravity host calling `cell attach --as bob --harness agy-attach` while host A
//     is live is REFUSED non-zero with `cell_already_bound`, leaving sessions.json untouched.
func TestCellAttachAgyReattachWithoutConversationGuidancePathE2E(t *testing.T) {
	f := newStartFix(t, "{}")
	seedStoredCell(t, f)

	attachDir, err := ccattach.Dir()
	if err != nil {
		t.Fatal(err)
	}
	selfPID := os.Getpid()
	selfStart, err := pf.ProcStart(selfPID)
	if err != nil || selfStart == "" {
		t.Fatalf("ProcStart(self): start=%q err=%v", selfStart, err)
	}
	host := agyplugin.HostIdentity{PID: selfPID, Start: selfStart}

	const conv = "5af4bf1f-ec0f-4ed5-943e-5b407f6260e5"
	const otherWindowConv = "99999999-ec0f-4ed5-943e-5b407f6260e9"
	const peerAid = "IAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	// Pre-restart binding exists in bindings.json for `conv`; sessions.json has only a dead prior host
	// (plus an unrelated dead window conversation) -> newestHostReg(attachDir, host) == nil.
	if _, err := ccattach.Bind(conv, ccattach.Entry{
		Name: "bob", InstanceID: testIID, MeshID: hookMeshID, MeshName: "gotest-isl", Harness: cli.AgyAttachHarness,
	}, "", nil, nil); err != nil {
		t.Fatalf("Bind setup: %v", err)
	}
	deadSess, _ := json.Marshal(map[string]any{
		"v": 1, "seq": 3,
		"regs": []any{
			map[string]any{"host_pid": 999999, "proc_start": "dead-1", "session_id": conv, "seq": 2, "fork": false},
			map[string]any{"host_pid": 999998, "proc_start": "dead-2", "session_id": otherWindowConv, "seq": 3, "fork": false},
		},
	})
	if err := os.WriteFile(filepath.Join(attachDir, "sessions.json"), deadSess, 0o600); err != nil {
		t.Fatal(err)
	}

	root, err := os.MkdirTemp("", "agye2e")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	stateDir, cfgDir, rtDir := filepath.Join(root, "s"), filepath.Join(root, "c"), filepath.Join(root, "r")
	for _, d := range []string{stateDir, cfgDir, rtDir} {
		if err := pf.MkdirAllPrivate(d); err != nil {
			t.Fatal(err)
		}
	}
	identPath := filepath.Join(stateDir, "identity.json")
	ident := proxy.EnsureIdentity(identPath, "bob", "isl")
	aid, _ := ident["aid"].(string)
	if err := os.WriteFile(filepath.Join(cfgDir, proxy.OverlayMarker), []byte(aid+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rtDir, proxy.HrunMarker), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range append(append([]string(nil), testiso.Dirs...), "A4SX_TEST_NO_ANCESTOR_CLAUDE", "A4SX_CLAUDE") {
		t.Setenv(k, os.Getenv(k))
	}
	p := proxy.New(map[string]any{
		"agent":         "bob",
		"island":        "isl",
		"proxy_id":      "p-bob",
		"identity_file": identPath,
		"state_dir":     stateDir,
		"config_dir":    cfgDir,
		"runtime_dir":   rtDir,
		"link_listen":   filepath.Join(root, "l.sock"),
		"harness":       proxy.AgyAttachHarness,
		"attach_dir":    attachDir,
		"attach_cell":   testIID,
		"flows":         []any{map[string]any{"from_aid": aid, "to_aid": peerAid, "direction": "both"}},
	})
	ml := &mesh.MeshLink{Peer: "p-alice", Aid: peerAid, Name: "alice"}
	p.OnMeshLinkUp(ml)
	annBlob, _ := json.Marshal(map[string]any{
		"kind": "announce", "name": "alice", "aid": peerAid,
		"origin_proxy": "p-alice", "slot": "L-alice", "launch": "L-alice", "seq": 1, "epoch": 1,
	})
	p.OnMeshFrame(ml, map[string]any{"v": proxy.V, "op": "announce", "ann": string(annBlob)})
	p.StartAgyAttach()

	if h := p.Harness(); h != nil {
		t.Fatalf("post-restart unbound proxy must announce zero presence, got Harness()=%v", h)
	}

	callMCP := func(req string) (map[string]any, bool) {
		t.Helper()
		var mcpOut bytes.Buffer
		if err := agyplugin.ServeMCP(strings.NewReader(req+"\n"), &mcpOut, agyplugin.MCPOpts{
			AttachDir: attachDir, Host: host, Aliases: true,
		}); err != nil {
			t.Fatalf("ServeMCP: %v", err)
		}
		var rpcResp map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(mcpOut.Bytes()), &rpcResp); err != nil {
			t.Fatalf("bad MCP reply %q: %v", mcpOut.String(), err)
		}
		res, _ := rpcResp["result"].(map[string]any)
		isErr, _ := res["isError"].(bool)
		content, _ := res["content"].([]any)
		txt, _ := content[0].(map[string]any)["text"].(string)
		var body map[string]any
		if err := json.Unmarshal([]byte(txt), &body); err != nil {
			t.Fatalf("bad tool JSON %q: %v", txt, err)
		}
		return body, isErr
	}

	// 1. Before re-attach: MCP status returns texts-agy-rebind-2 guidance.
	stBefore, isErr := callMCP(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a4sx_mesh_status","arguments":{}}}`)
	wantMsg := cli.ApplyNativeCmd("This Antigravity conversation isn't registered with a4sx yet (for example after a restart). Only if your user asks for it: run `a4sx cell attach --as bob --harness agy-attach` from this conversation's terminal to re-attach it.", cli.NativeCmd())
	if isErr || stBefore["bound"] != false || stBefore["conversation_bound"] != false || stBefore["message"] != wantMsg {
		t.Fatalf("unregistered MCP status = (isErr=%v, %v), want bound=false conversation_bound=false message=%q", isErr, stBefore, wantMsg)
	}

	// 2. B1 + N3 + texts-agy-attach-1a negative test: with NO verified Antigravity ancestor
	//    (even with A4SX_AGY_HOST_PID set in env!), both restart-case and explicit --conversation
	//    MUST fail non-zero with error=no_antigravity_host and verbatim 1a text.
	t.Setenv(agyplugin.EnvHostPID, strconv.Itoa(selfPID))
	t.Setenv(agyplugin.EnvHostStart, selfStart)
	prevResolve := resolveVerifiedAgyHost
	resolveVerifiedAgyHost = func() (agyplugin.HostIdentity, bool) { return agyplugin.HostIdentity{}, false }
	want1a := "a4sx: couldn't find the Antigravity window this runs in. Run it from inside the Antigravity conversation you want to attach."
	for _, argv := range [][]string{
		{"--as", "bob", "--harness", cli.AgyAttachHarness, "--json"},
		{"--as", "bob", "--harness", cli.AgyAttachHarness, "--conversation", otherWindowConv, "--json"},
	} {
		var outNoAnc, errNoAnc bytes.Buffer
		rcNoAnc, err := Cmd(cli.Streams{Out: &outNoAnc, Err: &errNoAnc}, argv)
		var resp map[string]any
		_ = json.Unmarshal(outNoAnc.Bytes(), &resp)
		if err != nil || rcNoAnc == 0 || resp["error"] != "no_antigravity_host" || !strings.Contains(outNoAnc.String(), want1a) {
			resolveVerifiedAgyHost = prevResolve
			t.Fatalf("1a violation for %v: got rc=%d err=%v out=%q, want error=no_antigravity_host + %q", argv, rcNoAnc, err, outNoAnc.String(), want1a)
		}
	}
	resolveVerifiedAgyHost = prevResolve
	// Step 1's MCP startup adopted the remembered comes-back binding as a restored mark (push target
	// only): presence names exactly `conv`, and the failed re-attach registered nothing (tools unbound).
	if h := p.Harness(); h == nil || h["sessionId"] != conv {
		t.Fatalf("restored mark presence must name the persisted conv %q, got Harness()=%v", conv, h)
	}
	if _, _, boundA := agyplugin.ResolveHostBinding(attachDir, host); boundA {
		t.Fatal("failed re-attach (or the restored mark) made host A bound")
	}

	// 3. Verified Antigravity host A: run the EXACT guidance command (`a4sx cell attach --as bob --harness agy-attach --json`).
	resolveVerifiedAgyHost = func() (agyplugin.HostIdentity, bool) { return host, true }
	var out, errOut bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{
		"--as", "bob", "--harness", cli.AgyAttachHarness, "--json",
	})
	resolveVerifiedAgyHost = prevResolve
	if err != nil || rc != 0 {
		t.Fatalf("re-attach command failed: rc=%d err=%v out=%q err=%q", rc, err, out.String(), errOut.String())
	}

	// 4. Immediately: Harness() targets the PERSISTED conversation_id (`conv`, never `otherWindowConv`),
	//    status is bound=true & conversation_bound=true, and send succeeds!
	if h := p.Harness(); h == nil || h["sessionId"] != conv {
		t.Fatalf("expected live Harness() pinned to persisted conv %q after re-attach, got %v", conv, h)
	}
	stAfter, isErr := callMCP(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a4sx_mesh_status","arguments":{}}}`)
	if isErr || stAfter["bound"] != true || stAfter["conversation_bound"] != true || stAfter["conversation_id"] != conv {
		t.Fatalf("MCP status after re-attach = (isErr=%v, %v), want bound=true conversation_bound=true conv=%q", isErr, stAfter, conv)
	}
	if msg, hasMsg := stAfter["message"]; hasMsg {
		if msg == wantMsg {
			t.Fatalf("bound status must not include unbound guidance: %v", msg)
		}
		wantPushMsg := cli.ApplyNativeCmd(strings.ReplaceAll(agyplugin.TextAgyPushEnvMissingCLI, "{name}", "bob"), cli.NativeCmd())
		if stAfter["push_env_missing"] != true || stAfter["push_ready"] == true || msg != wantPushMsg {
			t.Fatalf("bound status emitted unexpected message %v (push_env_missing=%v push_ready=%v)", msg, stAfter["push_env_missing"], stAfter["push_ready"])
		}
	}
	// Offline stub peer ml (zero-valued MeshLink) honestly returns ok:false + isErr:true + failed notice (matching agyplugin/mcp_test.go).
	sendRes, isErr := callMCP(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"a4sx_mesh_send_message","arguments":{"to":"alice","text":"hello after restart"}}}`)
	sendNotice, _ := sendRes["notice"].(map[string]any)
	noticeText, _ := sendNotice["text"].(string)
	if !isErr || sendRes["ok"] != false || sendRes["msg_id"] == "" || sendNotice == nil || sendNotice["failed"] != true || !strings.Contains(noticeText, "not sent to «alice»") {
		t.Fatalf("send_message after re-attach expected honest offline refusal, got isErr=%v body=%v", isErr, sendRes)
	}

	// 5. B2 + texts-agy-attach-1b negative test: a second LIVE Antigravity host B (parent PID) calling
	//    `cell attach --as bob --harness agy-attach` while host A is live MUST fail non-zero with
	//    error=cell_already_bound + verbatim 1b text, leaving sessions.json unchanged.
	otherPID := os.Getppid()
	otherStart, oerr := pf.ProcStart(otherPID)
	if oerr != nil || otherStart == "" || otherPID == selfPID {
		t.Fatalf("cannot resolve distinct live second host pid=%d start=%q err=%v", otherPID, otherStart, oerr)
	}
	hostB := agyplugin.HostIdentity{PID: otherPID, Start: otherStart}
	sessBeforeSecond, err := os.ReadFile(filepath.Join(attachDir, "sessions.json"))
	if err != nil {
		t.Fatal(err)
	}
	bindBeforeSecond, err := os.ReadFile(filepath.Join(attachDir, "bindings.json"))
	if err != nil {
		t.Fatal(err)
	}
	resolveVerifiedAgyHost = func() (agyplugin.HostIdentity, bool) { return hostB, true }
	t.Cleanup(func() { resolveVerifiedAgyHost = prevResolve })

	var outSecond, errSecond bytes.Buffer
	rcSecond, err := Cmd(cli.Streams{Out: &outSecond, Err: &errSecond}, []string{
		"--as", "bob", "--harness", cli.AgyAttachHarness, "--json",
	})
	var resp1b map[string]any
	_ = json.Unmarshal(outSecond.Bytes(), &resp1b)
	want1b := "a4sx: bob is already attached to another open Antigravity window. Detach it there or close that window first."
	if err != nil || rcSecond == 0 || resp1b["error"] != "cell_already_bound" || !strings.Contains(outSecond.String(), want1b) {
		t.Fatalf("1b violation: second live host must fail non-zero with cell_already_bound + 1b, got rc=%d err=%v out=%q", rcSecond, err, outSecond.String())
	}
	sessAfterSecond, _ := os.ReadFile(filepath.Join(attachDir, "sessions.json"))
	if !bytes.Equal(sessBeforeSecond, sessAfterSecond) {
		t.Fatalf("1b violation: refused second host mutated sessions.json")
	}

	// 6. PRE-GUIDANCE-PATH-WORKS for texts-agy-attach-1c -> --force -> texts-agy-attach-1d:
	//    Host B runs `--conversation <otherWindowConv>` WITHOUT --force -> gets 1c + zero mutation.
	var out1c, err1c bytes.Buffer
	rc1c, err := Cmd(cli.Streams{Out: &out1c, Err: &err1c}, []string{
		"--as", "bob", "--harness", cli.AgyAttachHarness, "--conversation", otherWindowConv, "--json",
	})
	var resp1c map[string]any
	_ = json.Unmarshal(out1c.Bytes(), &resp1c)
	want1c := "a4sx: bob is already attached to another open Antigravity window. Detach it there first, or run this again with --force to move it here."
	if err != nil || rc1c == 0 || resp1c["error"] != "cell_already_bound" || !strings.Contains(out1c.String(), want1c) {
		t.Fatalf("1c violation: explicit --conversation without --force must fail with cell_already_bound + 1c, got rc=%d err=%v out=%q", rc1c, err, out1c.String())
	}
	sessAfter1c, _ := os.ReadFile(filepath.Join(attachDir, "sessions.json"))
	bindAfter1c, _ := os.ReadFile(filepath.Join(attachDir, "bindings.json"))
	if !bytes.Equal(sessBeforeSecond, sessAfter1c) || !bytes.Equal(bindBeforeSecond, bindAfter1c) {
		t.Fatalf("1c violation: refused --conversation mutated sessions.json or bindings.json")
	}

	//    Host B follows 1c's advice and runs `--conversation <otherWindowConv> --force` -> succeeds with 1d,
	//    moves binding cleanly to host B (`otherWindowConv`), and host A is no longer bound!
	var out1d, err1d bytes.Buffer
	rc1d, err := Cmd(cli.Streams{Out: &out1d, Err: &err1d}, []string{
		"--as", "bob", "--harness", cli.AgyAttachHarness, "--conversation", otherWindowConv, "--force", "--json",
	})
	want1d := "Moved bob to this conversation. The other Antigravity window is no longer attached."
	if err != nil || rc1d != 0 || !strings.Contains(out1d.String(), want1d) {
		t.Fatalf("1d violation: --force move failed: rc=%d err=%v out=%q err=%q", rc1d, err, out1d.String(), err1d.String())
	}
	if _, _, stillBoundA := agyplugin.ResolveHostBinding(attachDir, host); stillBoundA {
		t.Fatal("1d violation: host A must no longer be bound after --force move to host B")
	}
	gotSIDB, bdB, boundB := agyplugin.ResolveHostBinding(attachDir, hostB)
	if !boundB || gotSIDB != otherWindowConv || bdB["instance_id"] != testIID {
		t.Fatalf("1d violation: host B expected bound to (%q, %q), got (%q, %v, %v)", otherWindowConv, testIID, gotSIDB, bdB, boundB)
	}
	if h := p.Harness(); h == nil || h["sessionId"] != otherWindowConv {
		t.Fatalf("1d violation: Harness() expected %q after --force move, got %v", otherWindowConv, h)
	}
}

// F3: failed `cell attach --harness agy-attach --conversation <id>` must undo its session registration
// so an earlier host registration/binding is not shadowed.
func TestCellAttachAgyUndoRestoresPriorHostSession(t *testing.T) {
	origIsWin := isWindows
	isWindows = func() bool { return true }
	t.Cleanup(func() { isWindows = origIsWin })

	f := newStartFix(t, "{}")
	seedStoredCell(t, f)

	selfPID := os.Getpid()
	selfStart, err := pf.ProcStart(selfPID)
	if err != nil || selfStart == "" {
		t.Fatalf("ProcStart(self): start=%q err=%v", selfStart, err)
	}
	t.Setenv(agyplugin.EnvHostPID, strconv.Itoa(selfPID))
	t.Setenv(agyplugin.EnvHostStart, selfStart)
	host := agyplugin.HostIdentity{PID: selfPID, Start: selfStart}

	attachDir, err := ccattach.Dir()
	if err != nil {
		t.Fatal(err)
	}
	const prevConv = "11111111-2222-4333-8444-555555555555"
	const otherIID = "ins_PriorBoundCell001"
	if _, err := ccattach.Bind(prevConv, ccattach.Entry{
		Name: "alice", InstanceID: otherIID, MeshID: hookMeshID, MeshName: "gotest-isl", Harness: cli.AgyAttachHarness,
	}, "", nil, nil); err != nil {
		t.Fatal(err)
	}
	if !agyplugin.RegisterSession(attachDir, host, prevConv, "", "startup", false) {
		t.Fatal("failed to seed prior host session")
	}

	// Cause attach to fail after Bind+RegisterSession: make RegisterSessionWithUndo + undo directly
	// verified, AND test via Cmd with a cell-removed proxy refusal (403 removed) which triggers undo() at attach.go:284.
	const newConv = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	undoFn, ok := agyplugin.RegisterSessionWithUndo(attachDir, host, newConv, "", "attach", false)
	if !ok || undoFn == nil {
		t.Fatal("RegisterSessionWithUndo failed")
	}
	// While newConv is registered, it shadows prevConv (unbound for newConv).
	if _, _, bound := agyplugin.ResolveHostBinding(attachDir, host); bound {
		t.Fatal("expected newConv to shadow prevConv before undo")
	}
	undoFn()
	gotSID, bd, bound := agyplugin.ResolveHostBinding(attachDir, host)
	if !bound || gotSID != prevConv || bd["instance_id"] != otherIID {
		t.Fatalf("F3 violation: undo did not restore prior host session: got (%q, %v, %v)", gotSID, bd, bound)
	}
}

// N1 regression: a binding written via /v1/bind (a4sx_mesh_bind_conversation) must stamp
// "harness": "agy-attach" in bindings.json so that after the proxy exits cleanly (deleting
// cells/<iid>.json), StartForHookAgy / RunSessionStart successfully restarts it.
func TestBindConversationStampsAgyHarnessForHookRestart(t *testing.T) {
	f := newStartFix(t, "{}")
	seedStoredCell(t, f)

	selfPID := os.Getpid()
	selfStart, err := pf.ProcStart(selfPID)
	if err != nil || selfStart == "" {
		t.Fatalf("ProcStart(self): start=%q err=%v", selfStart, err)
	}
	host := agyplugin.HostIdentity{PID: selfPID, Start: selfStart}

	attachDir, err := ccattach.Dir()
	if err != nil {
		t.Fatal(err)
	}
	const conv = "5cf4bf1f-ec0f-4ed5-943e-5b407f6260e5"
	if !agyplugin.RegisterSession(attachDir, host, conv, "", "startup", false) {
		t.Fatal("RegisterSession failed")
	}

	root, err := os.MkdirTemp("", "agyn1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	stateDir, cfgDir, rtDir := filepath.Join(root, "s"), filepath.Join(root, "c"), filepath.Join(root, "r")
	for _, d := range []string{stateDir, cfgDir, rtDir} {
		if err := pf.MkdirAllPrivate(d); err != nil {
			t.Fatal(err)
		}
	}
	identPath := filepath.Join(stateDir, "identity.json")
	ident := proxy.EnsureIdentity(identPath, "bob", "isl")
	aid, _ := ident["aid"].(string)
	if err := os.WriteFile(filepath.Join(cfgDir, proxy.OverlayMarker), []byte(aid+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rtDir, proxy.HrunMarker), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range append(append([]string(nil), testiso.Dirs...), "A4SX_TEST_NO_ANCESTOR_CLAUDE", "A4SX_CLAUDE") {
		t.Setenv(k, os.Getenv(k))
	}
	p := proxy.New(map[string]any{
		"agent":         "bob",
		"island":        "isl",
		"proxy_id":      "p-bob",
		"identity_file": identPath,
		"state_dir":     stateDir,
		"config_dir":    cfgDir,
		"runtime_dir":   rtDir,
		"link_listen":   filepath.Join(root, "l.sock"),
		"harness":       proxy.AgyAttachHarness,
		"attach_dir":    attachDir,
		"attach_cell":   testIID,
	})
	p.StartAgyAttach()

	// 1. Bind via MCP a4sx_mesh_bind_conversation (/v1/bind -> writeBinding).
	reqLine := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a4sx_mesh_bind_conversation","arguments":{"conversation_id":"` + conv + `"}}}` + "\n"
	var mcpOut bytes.Buffer
	if err := agyplugin.ServeMCP(strings.NewReader(reqLine), &mcpOut, agyplugin.MCPOpts{
		AttachDir: attachDir, CellIID: testIID, Host: host, Aliases: true,
	}); err != nil {
		t.Fatalf("ServeMCP: %v", err)
	}
	var rpcResp map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(mcpOut.Bytes()), &rpcResp); err != nil {
		t.Fatalf("bad MCP reply %q: %v", mcpOut.String(), err)
	}
	res, _ := rpcResp["result"].(map[string]any)
	content, _ := res["content"].([]any)
	txt, _ := content[0].(map[string]any)["text"].(string)
	var bindBody map[string]any
	if err := json.Unmarshal([]byte(txt), &bindBody); err != nil {
		t.Fatalf("bad bind JSON %q: %v", txt, err)
	}
	if res["isError"] == true || bindBody["bound"] != true || bindBody["conversation_id"] != conv {
		t.Fatalf("bind_conversation failed: isError=%v body=%v", res["isError"], bindBody)
	}
	if sid, h := latestBound(testIID); sid != conv || h != cli.AgyAttachHarness {
		t.Fatalf("N1 violation: /v1/bind wrote (%q, %q), want (%q, %q)", sid, h, conv, cli.AgyAttachHarness)
	}

	// 2. Simulate clean proxy exit (cells/<iid>.json removed).
	_ = os.Remove(filepath.Join(attachDir, "cells", testIID+".json"))
	if ccattach.ProxyState(testIID) != nil {
		t.Fatal("expected ProxyState to be nil after clean exit")
	}

	// 3. RunSessionStart -> StartForHookAgy MUST restart the proxy using the agy-attach binding.
	origStart := agyplugin.StartProxyFunc
	var starts int
	agyplugin.StartProxyFunc = func(d, iid string) {
		starts++
		StartForHookAgy(d, iid)
	}
	t.Cleanup(func() { agyplugin.StartProxyFunc = origStart })

	agyplugin.RunSessionStart(attachDir, host, strings.NewReader(`{"conversation_id":"`+conv+`"}`))
	if starts != 1 {
		t.Fatalf("expected StartProxyFunc called once, got %d", starts)
	}
	if ccattach.ProxyState(testIID) == nil {
		t.Fatalf("N1 violation: StartForHookAgy refused to restart proxy after /v1/bind + clean exit (why=%q)", last.Why)
	}
}

// When bindings.json has a binding for a cell with empty harness and StartForHookAgy
// skips it, it MUST log the exact verbatim skip line to proxy.log (using cell name, else iid).
func TestStartForHookAgyLogsNoHarnessBinding(t *testing.T) {
	f := newStartFix(t, "{}")
	c := f.cell
	old := hookEntry
	hookEntry = func(iid string) *cli.Cell {
		if iid == testIID {
			return &c
		}
		return nil
	}
	defer func() { hookEntry = old }()

	attachDir, err := ccattach.Dir()
	if err != nil {
		t.Fatal(err)
	}
	bindDoc := `{"v":1,"sessions":{"conv-legacy-1":{"seq":1,"instance_id":"` + testIID + `","cell":"bob"}}}`
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	StartForHookAgy(attachDir, testIID)
	if ccattach.ProxyState(testIID) != nil {
		t.Fatal("StartForHookAgy must skip binding with empty harness")
	}
	logPath := filepath.Join(ccattach.ProxyDirOf(attachDir, testIID), proxyLogName)
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("expected proxy.log to be written: %v", err)
	}
	want := "cell bob: binding has no harness; bind it again once to restart it automatically"
	if !strings.Contains(string(raw), want) {
		t.Fatalf("proxy.log missing verbatim skip line %q; got %q", want, string(raw))
	}

	// Fallback to iid when neither binding nor hookEntry has a cell name.
	hookEntry = func(string) *cli.Cell { return nil }
	const otherIID = "ins_NoNameLegacyCell01"
	bindDoc2 := `{"v":1,"sessions":{"conv-legacy-2":{"seq":2,"instance_id":"` + otherIID + `"}}}`
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindDoc2), 0o600); err != nil {
		t.Fatal(err)
	}
	StartForHookAgy(attachDir, otherIID)
	raw2, err := os.ReadFile(filepath.Join(ccattach.ProxyDirOf(attachDir, otherIID), proxyLogName))
	if err != nil {
		t.Fatalf("expected fallback proxy.log to be written: %v", err)
	}
	want2 := "cell " + otherIID + ": binding has no harness; bind it again once to restart it automatically"
	if !strings.Contains(string(raw2), want2) {
		t.Fatalf("fallback proxy.log missing verbatim skip line %q; got %q", want2, string(raw2))
	}
}

// H2: Automated callers (StartForHookHarness / orchestrator) MUST NOT clear the `stopped`
// sentinel and MUST re-check it after acquiring start.lock/attach.lock right before spawning.
func TestStartForHookHarnessRespectsStoppedSentinelRace(t *testing.T) {
	f := newStartFix(t, "{}")
	seedStoredCell(t, f)
	attachDir := ccattach.Root()
	if err := os.MkdirAll(attachDir, 0o700); err != nil {
		t.Fatal(err)
	}

	prevHook := automatedBeforeLockHook
	t.Cleanup(func() { automatedBeforeLockHook = prevHook })

	// Simulate `mesh cell stop` writing the stopped sentinel AFTER the initial fast-path
	// check passes, right before lock acquisition.
	hookFired := false
	automatedBeforeLockHook = func() {
		hookFired = true
		ccattach.StopMarkInDir(attachDir, testIID, true)
	}

	StartForHookHarness(attachDir, testIID, cli.AgyAttachHarness)

	if !hookFired {
		t.Fatal("expected automatedBeforeLockHook to fire")
	}
	if !ccattach.StoppedInDir(attachDir, testIID) {
		t.Fatal("H2 violation: automated start cleared the stopped sentinel")
	}
	if st := ccattach.ProxyStateInDir(attachDir, testIID); st != nil {
		t.Fatalf("H2 violation: automated start spawned proxy despite stopped sentinel: %v", st)
	}
}

// C3: unknown/internal `--harness` values refuse cleanly without ever falling through
// to the Claude Code attach path (all 5 pull-only harnesses are now wired in G3 Part B).
func TestCellAttachRefusesOpencodeAndClaudeDesktopWithoutClaudeFallthrough(t *testing.T) {
	f := newStartFix(t, "{}")
	seedStoredCell(t, f)
	for _, h := range []string{"unknown-harness", "mcp-attach"} {
		var out, errOut bytes.Buffer
		rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{"--as", "bob", "--harness", h, "--json"})
		if err == nil && rc == 0 {
			t.Fatalf("expected clean refusal for --harness %s, got rc=%d out=%q errOut=%q", h, rc, out.String(), errOut.String())
		}
		if !strings.Contains(out.String(), "claude-attach or agy-attach") && !strings.Contains(errOut.String(), "claude-attach or agy-attach") {
			t.Fatalf("expected bad-harness refusal for %s, got out=%q errOut=%q", h, out.String(), errOut.String())
		}
	}
}

// A5 Core: StartForHookHarness and StartForHookMCPHarness launch mcp-attach proxies with
// `--harness-kind mcp-attach --harness <display>` and scrubbed env for all pull-mode harnesses.
func TestStartForHookMCPHarnessesPassDisplayAndRespectStopped(t *testing.T) {
	for _, disp := range []string{
		cli.ClaudeDesktopHarness,
		cli.CodexCLIHarness,
		cli.CodexDesktopHarness,
		cli.GrokBuildHarness,
		cli.CursorHarness,
	} {
		h, gotDisp, err := normalizeHarnessSpec(disp)
		if err != nil || h != cli.MCPAttachHarness || gotDisp != disp {
			t.Fatalf("normalizeHarnessSpec(%q) = (%q, %q, %v), want (%q, %q, nil)", disp, h, gotDisp, err, cli.MCPAttachHarness, disp)
		}
	}
	if _, _, err := normalizeHarnessSpec("bogus-harness"); err == nil {
		t.Fatal("normalizeHarnessSpec accepted bogus-harness")
	}

	for _, disp := range []string{cli.CursorHarness, cli.CodexDesktopHarness, cli.CodexCLIHarness, cli.GrokBuildHarness} {
		t.Run(disp, func(t *testing.T) {
			f := newStartFix(t, `{"mcp_attach":true}`)
			seedStoredCell(t, f)
			attachDir := ccattach.Root()
			if err := os.MkdirAll(attachDir, 0o700); err != nil {
				t.Fatal(err)
			}

			// Stopped sentinel must block StartForHookMCPHarness.
			ccattach.StopMarkInDir(attachDir, testIID, true)
			StartForHookMCPHarness(attachDir, testIID, cli.MCPAttachHarness, disp, nil)
			if st := ccattach.ProxyStateInDir(attachDir, testIID); st != nil {
				t.Fatalf("StartForHookMCPHarness spawned %s proxy despite stopped sentinel: %v", disp, st)
			}
			ccattach.StopMarkInDir(attachDir, testIID, false)

			// Unstopped: spawns with --harness-kind mcp-attach --harness <disp>.
			StartForHookHarness(attachDir, testIID, disp)
			st := ccattach.ProxyStateInDir(attachDir, testIID)
			if st == nil {
				t.Fatalf("StartForHookHarness(%q) did not start proxy: why=%q", disp, last.Why)
			}
			gotKind, _ := os.ReadFile(filepath.Join(f.out, "harness.txt"))
			gotDisp, _ := os.ReadFile(filepath.Join(f.out, "harness_display.txt"))
			if string(gotKind) != cli.MCPAttachHarness {
				t.Fatalf("spawned --harness-kind = %q, want %q", string(gotKind), cli.MCPAttachHarness)
			}
			if string(gotDisp) != disp {
				t.Fatalf("spawned --harness = %q, want %q", string(gotDisp), disp)
			}
		})
	}

	// Negative test: unknown / non-allowlisted harnessDisplay is refused fail-closed in
	// both StartForHookMCPHarness and proxyArgvHarnessInDirWithDisplay.
	t.Run("refuses_unknown_harness_display", func(t *testing.T) {
		f := newStartFix(t, `{"mcp_attach":true}`)
		seedStoredCell(t, f)
		attachDir := ccattach.Root()
		if err := os.MkdirAll(attachDir, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, badDisp := range []string{"unknown-shell", "mcp-attach", "--inject", "../escape"} {
			StartForHookMCPHarness(attachDir, testIID, cli.MCPAttachHarness, badDisp, nil)
			if st := ccattach.ProxyStateInDir(attachDir, testIID); st != nil {
				t.Fatalf("StartForHookMCPHarness spawned proxy for disallowed harnessDisplay %q: %v", badDisp, st)
			}
			if _, _, err := proxyArgvHarnessInDirWithDisplay(cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}, f.cell, cli.MCPAttachHarness, badDisp, attachDir); err == nil {
				t.Fatalf("proxyArgvHarnessInDirWithDisplay accepted disallowed harnessDisplay %q", badDisp)
			}
		}
	})
}
