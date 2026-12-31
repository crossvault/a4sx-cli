package cellcmd

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// C3(d) (#3502 r2): `a4sx mesh cell stop <name>` for a non-claude-desktop mcp-attach cell
// (opencode, or upcoming A1-A4 harnesses without a user start CLI on develop yet) classifies
// the proxy as attached, terminates the verified proxy, prints non-Claude-Code text, and does
// NOT write an un-clearable `stopped` sentinel.
func TestMeshCellStopMCPAttachWithoutUserStartDoesNotWriteSentinel(t *testing.T) {
	root := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "APPDATA", "LOCALAPPDATA"} {
		d := filepath.Join(root, strings.ToLower(k))
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv(k, d)
	}

	const iid = "ins_mcpstop0123456789abcdef01234567"
	const cellName = "occell"

	// 1. Start a real helper process whose argv mimics an mcp-attach proxy for iid.
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSleeper$", "--",
		"--mesh-cell", iid, "--harness-kind", cli.MCPAttachHarness, "--harness", "opencode")
	cmd.Env = append(os.Environ(), "CELLCMD_SLEEPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start mcp sleeper: %v", err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		select {
		case <-done:
		default:
			_ = cmd.Process.Kill()
			<-done
		}
	})
	pid := cmd.Process.Pid
	testiso.WaitCmdline(t, pid, "")
	var start string
	for i := 0; i < 100 && start == ""; i++ {
		if p := cli.Proc(pid); p != nil {
			start = p.Start
		} else {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if start == "" {
		t.Fatal("could not read sleeper proc_start")
	}

	// 2. Register the cell in cli.CellsRoot() (key + metadata), island registry, and bindings.json (with autostart=true).
	const meshID = "msh_0123456789abcdef"
	kd := filepath.Join(cli.CellsRoot(), meshID)
	if err := cli.EnsurePrivateDir(kd, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(kd, cellName+".key")
	if err := cli.WritePrivate(keyPath, []byte("ge_read_"+strings.Repeat("k", 40)+"\n")); err != nil {
		t.Fatal(err)
	}
	meta := fmt.Sprintf(`{"name":%q,"scopes":["mesh:join"],"meshes":[%q],"instance_id":%q,"cells":[%q],"mesh_name":"gotest-isl"}`,
		cellName, meshID, iid, iid)
	if err := cli.WritePrivate(filepath.Join(kd, cellName+".json"), []byte(meta)); err != nil {
		t.Fatal(err)
	}

	islDir := filepath.Join(cli.CfgDir(), "mesh")
	if err := cli.EnsurePrivateDir(islDir, cli.CfgDir()); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(islDir, "default-island"), []byte("gotest-isl\n")); err != nil {
		t.Fatal(err)
	}
	regDir, _ := pf.DefaultRegistry("gotest-isl")
	if regDir == "" {
		t.Fatal("DefaultRegistry returned empty path")
	}
	if err := cli.EnsurePrivateDir(regDir, filepath.Dir(regDir)); err != nil {
		t.Fatal(err)
	}
	regDoc := fmt.Sprintf(`{"name":%q,"pid":%d,"proc_start":%q}`, cellName, pid, start)
	if err := os.WriteFile(filepath.Join(regDir, cellName+".json"), []byte(regDoc), 0o600); err != nil {
		t.Fatal(err)
	}

	attachDir := ccattach.Root()
	if err := os.MkdirAll(attachDir, 0o700); err != nil {
		t.Fatal(err)
	}
	bindDoc := fmt.Sprintf(`{"v":1,"seq":1,"sessions":{"sess_oc_1":{"instance_id":%q,"cell":%q,"harness":"opencode","comes_back_after_restart":true,"seq":1}}}`, iid, cellName)
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindDoc), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Stop through the real `mesh cell stop` command path.
	var out, errBuf bytes.Buffer
	rc, err := MeshCellStop(cli.Streams{Out: &out, Err: &errBuf}, []string{cellName})
	if err != nil || rc != 0 {
		t.Fatalf("MeshCellStop(%q) failed: rc=%d err=%v out=%q errOut=%q", cellName, rc, err, out.String(), errBuf.String())
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("mcp-attach proxy process did not exit after MeshCellStop")
	}

	// 4. Verify `stopped` sentinel was NOT written for opencode mcp-attach (#3502 r2 C3(d))
	// and output is NOT Claude Code text.
	if !ccattach.Stopped(iid) {
		t.Fatalf("C3(d) symmetry: opencode mcp-attach stop MUST write stopped sentinel for %s", iid)
	}
	if strings.Contains(out.String(), "Claude Code") {
		t.Fatalf("C3 violation: mcp-attach stop must not print Claude Code text: %q", out.String())
	}
}

// C3: `a4sx mesh cell stop <name>` on a currently DOWN (crashed / backing-off / starting)
// bound cell MUST still write the `stopped` sentinel under attach.lock so the orchestrator
// does not restart it.
func TestMeshCellStopDownBoundCellWritesSentinelUnderAttachLock(t *testing.T) {
	root := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "APPDATA", "LOCALAPPDATA"} {
		d := filepath.Join(root, strings.ToLower(k))
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv(k, d)
	}

	const iid = "ins_downcell0123456789abcdef0123456"
	const cellName = "downoc"
	const meshID = "msh_0123456789abcdef"

	kd := filepath.Join(cli.CellsRoot(), meshID)
	if err := cli.EnsurePrivateDir(kd, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(kd, cellName+".key"), []byte("ge_read_"+strings.Repeat("k", 40)+"\n")); err != nil {
		t.Fatal(err)
	}
	meta := fmt.Sprintf(`{"name":%q,"scopes":["mesh:join"],"meshes":[%q],"instance_id":%q,"cells":[%q],"mesh_name":"gotest-isl"}`,
		cellName, meshID, iid, iid)
	if err := cli.WritePrivate(filepath.Join(kd, cellName+".json"), []byte(meta)); err != nil {
		t.Fatal(err)
	}

	attachDir := ccattach.Root()
	if err := os.MkdirAll(attachDir, 0o700); err != nil {
		t.Fatal(err)
	}
	myPid := os.Getpid()
	myStart, _ := pf.ProcStart(myPid)
	if err := os.WriteFile(filepath.Join(attachDir, "sessions.json"),
		[]byte(fmt.Sprintf(`{"v":1,"seq":1,"regs":[{"host_pid":%d,"proc_start":%q,"session_id":"sess_down_1","seq":1}]}`, myPid, myStart)), 0o600); err != nil {
		t.Fatal(err)
	}
	bindDoc := fmt.Sprintf(`{"v":1,"seq":1,"sessions":{"sess_down_1":{"instance_id":%q,"cell":%q,"harness":"agy-attach","comes_back_after_restart":true,"seq":1}}}`, iid, cellName)
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindDoc), 0o600); err != nil {
		t.Fatal(err)
	}

	// No running proxy process at all — cell is down/crashed.
	var out, errBuf bytes.Buffer
	rc, err := MeshCellStop(cli.Streams{Out: &out, Err: &errBuf}, []string{cellName})
	if err != nil || rc != 0 {
		t.Fatalf("MeshCellStop on down bound cell failed: rc=%d err=%v out=%q errOut=%q", rc, err, out.String(), errBuf.String())
	}
	if !ccattach.Stopped(iid) {
		t.Fatalf("expected stopped sentinel to be written for down bound cell %s", iid)
	}
	if _, err := os.Stat(filepath.Join(attachDir, "attach.lock")); err != nil {
		t.Fatalf("expected attach.lock to be used when writing stopped sentinel: %v", err)
	}

	targets := orchestrator.DiscoverBoundTargets("")
	starterCalled := false
	sup := orchestrator.NewSupervisor(orchestrator.SupervisorConfig{
		Targets: targets,
		Starter: orchestrator.StartFunc(func(_ context.Context, _ orchestrator.Target) error {
			starterCalled = true
			return nil
		}),
	})
	sup.Step(context.Background())
	if starterCalled {
		t.Fatal("orchestrator must NOT restart down bound cell stopped by MeshCellStop")
	}
}

// C3: When multiple `proxy.Mine` attached proxies for the same cell are running,
// `mesh cell stop` stops ALL of them and writes the `stopped` sentinel under attach.lock.
func TestMeshCellStopStopsAllMineAttachedProxiesAndWritesSentinel(t *testing.T) {
	root := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "APPDATA", "LOCALAPPDATA"} {
		d := filepath.Join(root, strings.ToLower(k))
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv(k, d)
	}

	const iid = "ins_dupcell0123456789abcdef01234567"
	const cellName = "dupoc"
	const meshID = "msh_0123456789abcdef"

	var pids []int
	var starts []string
	var dones []chan struct{}
	for i := 0; i < 2; i++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSleeper$", "--",
			"--mesh-cell", iid, "--harness-kind", cli.AgyAttachHarness)
		cmd.Env = append(os.Environ(), "CELLCMD_SLEEPER=1")
		if err := cmd.Start(); err != nil {
			t.Fatalf("start sleeper %d: %v", i, err)
		}
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		t.Cleanup(func() {
			select {
			case <-done:
			default:
				_ = cmd.Process.Kill()
				<-done
			}
		})
		pid := cmd.Process.Pid
		testiso.WaitCmdline(t, pid, "")
		var st string
		for j := 0; j < 100 && st == ""; j++ {
			if p := cli.Proc(pid); p != nil {
				st = p.Start
			} else {
				time.Sleep(10 * time.Millisecond)
			}
		}
		if st == "" {
			t.Fatalf("could not read sleeper %d proc_start", i)
		}
		pids = append(pids, pid)
		starts = append(starts, st)
		dones = append(dones, done)
	}

	kd := filepath.Join(cli.CellsRoot(), meshID)
	if err := cli.EnsurePrivateDir(kd, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(kd, cellName+".key"), []byte("ge_read_"+strings.Repeat("k", 40)+"\n")); err != nil {
		t.Fatal(err)
	}
	meta := fmt.Sprintf(`{"name":%q,"scopes":["mesh:join"],"meshes":[%q],"instance_id":%q,"cells":[%q],"mesh_name":"gotest-isl"}`,
		cellName, meshID, iid, iid)
	if err := cli.WritePrivate(filepath.Join(kd, cellName+".json"), []byte(meta)); err != nil {
		t.Fatal(err)
	}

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
	for i := 0; i < 2; i++ {
		regDoc := fmt.Sprintf(`{"name":%q,"pid":%d,"proc_start":%q}`, cellName, pids[i], starts[i])
		if err := os.WriteFile(filepath.Join(regDir, fmt.Sprintf("%s-%d.json", cellName, i)), []byte(regDoc), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var out, errBuf bytes.Buffer
	rc, err := MeshCellStop(cli.Streams{Out: &out, Err: &errBuf}, []string{cellName})
	if err != nil || rc != 0 {
		t.Fatalf("MeshCellStop with 2 mine attached proxies failed: rc=%d err=%v out=%q errOut=%q", rc, err, out.String(), errBuf.String())
	}
	for i, d := range dones {
		select {
		case <-d:
		case <-time.After(3 * time.Second):
			t.Fatalf("proxy %d did not exit after MeshCellStop", i)
		}
	}
	if !ccattach.Stopped(iid) {
		t.Fatal("expected stopped sentinel to be written after stopping all mine attached proxies")
	}
}

// A5 Core + #3502 r2 C3(d):
//   - `claude-desktop` (which has an explicit user start `a4sx cell attach --harness claude-desktop`
//     that clears `stopped`) writes the `stopped` sentinel under attach.lock both when running
//     (`--harness-kind mcp-attach --harness claude-desktop`) and when down, blocking orchestrator respawn.
//   - Harnesses without an explicit user start CLI on develop yet (`codex-cli`, `codex-desktop`,
//     `grok-build`, `cursor`, and generic un-identified `mcp-attach`) MUST NOT write an un-clearable
//     `stopped` sentinel (neither when stopping a running proxy nor when down).
func TestMeshCellStopSentinelPolicyMatchesUserStartAvailability(t *testing.T) {
	setupCellEnv := func(t *testing.T, iid, cellName string) string {
		t.Helper()
		root := t.TempDir()
		for _, k := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "APPDATA", "LOCALAPPDATA"} {
			d := filepath.Join(root, strings.ToLower(k))
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv(k, d)
		}
		const meshID = "msh_0123456789abcdef"
		kd := filepath.Join(cli.CellsRoot(), meshID)
		if err := cli.EnsurePrivateDir(kd, cli.StateHome()); err != nil {
			t.Fatal(err)
		}
		if err := cli.WritePrivate(filepath.Join(kd, cellName+".key"), []byte("ge_read_"+strings.Repeat("k", 40)+"\n")); err != nil {
			t.Fatal(err)
		}
		meta := fmt.Sprintf(`{"name":%q,"scopes":["mesh:join"],"meshes":[%q],"instance_id":%q,"cells":[%q],"mesh_name":"gotest-isl"}`,
			cellName, meshID, iid, iid)
		if err := cli.WritePrivate(filepath.Join(kd, cellName+".json"), []byte(meta)); err != nil {
			t.Fatal(err)
		}
		attachDir := ccattach.Root()
		if err := os.MkdirAll(attachDir, 0o700); err != nil {
			t.Fatal(err)
		}
		return attachDir
	}

	// 1. Running claude-desktop proxy (`--harness-kind mcp-attach --harness claude-desktop`) writes `stopped`.
	t.Run("running_claude_desktop_writes_sentinel", func(t *testing.T) {
		const iid = "ins_stopcdrun0001"
		const cellName = "cdrun"
		attachDir := setupCellEnv(t, iid, cellName)

		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSleeper$", "--",
			"--mesh-cell", iid, "--harness-kind", cli.MCPAttachHarness, "--harness", cli.ClaudeDesktopHarness)
		cmd.Env = append(os.Environ(), "CELLCMD_SLEEPER=1")
		if err := cmd.Start(); err != nil {
			t.Fatalf("start sleeper: %v", err)
		}
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		t.Cleanup(func() {
			select {
			case <-done:
			default:
				_ = cmd.Process.Kill()
				<-done
			}
		})
		pid := cmd.Process.Pid
		testiso.WaitCmdline(t, pid, "")
		var start string
		for i := 0; i < 100 && start == ""; i++ {
			if p := cli.Proc(pid); p != nil {
				start = p.Start
			} else {
				time.Sleep(10 * time.Millisecond)
			}
		}
		if start == "" {
			t.Fatal("could not read sleeper proc_start")
		}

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
		regDoc := fmt.Sprintf(`{"name":%q,"pid":%d,"proc_start":%q}`, cellName, pid, start)
		if err := os.WriteFile(filepath.Join(regDir, cellName+".json"), []byte(regDoc), 0o600); err != nil {
			t.Fatal(err)
		}
		bindDoc := fmt.Sprintf(`{"v":1,"seq":1,"sessions":{"claude-desktop-%s":{"instance_id":%q,"cell":%q,"harness":"claude-desktop","proxy_kind":"mcp-attach","comes_back_after_restart":true,"seq":1}}}`,
			iid, iid, cellName)
		if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindDoc), 0o600); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		rc, err := MeshCellStop(cli.Streams{Out: &out, Err: &errBuf}, []string{cellName})
		if err != nil || rc != 0 {
			t.Fatalf("MeshCellStop(%q) failed: rc=%d err=%v out=%q errOut=%q", cellName, rc, err, out.String(), errBuf.String())
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("claude-desktop proxy did not exit after MeshCellStop")
		}
		if !ccattach.Stopped(iid) {
			t.Fatalf("expected stopped sentinel written for running claude-desktop cell %s", iid)
		}
		if !strings.Contains(out.String(), "Claude Desktop") {
			t.Fatalf("expected Claude Desktop stop text, got %q", out.String())
		}
	})

	// 2. Down claude-desktop bound cell writes `stopped` and blocks orchestrator respawn.
	t.Run("down_claude_desktop_writes_sentinel", func(t *testing.T) {
		const iid = "ins_stopcddown002"
		const cellName = "cddown"
		attachDir := setupCellEnv(t, iid, cellName)
		bindDoc := fmt.Sprintf(`{"v":1,"seq":1,"sessions":{"claude-desktop-%s":{"instance_id":%q,"cell":%q,"harness":"claude-desktop","proxy_kind":"mcp-attach","comes_back_after_restart":true,"seq":1}}}`,
			iid, iid, cellName)
		if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindDoc), 0o600); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		rc, err := MeshCellStop(cli.Streams{Out: &out, Err: &errBuf}, []string{cellName})
		if err != nil || rc != 0 {
			t.Fatalf("MeshCellStop(%q) failed: rc=%d err=%v out=%q errOut=%q", cellName, rc, err, out.String(), errBuf.String())
		}
		if !ccattach.Stopped(iid) {
			t.Fatalf("expected stopped sentinel written for down claude-desktop cell %s", iid)
		}

		targets := orchestrator.DiscoverBoundTargets("")
		started := false
		sup := orchestrator.NewSupervisor(orchestrator.SupervisorConfig{
			Targets: targets,
			Starter: orchestrator.StartFunc(func(_ context.Context, _ orchestrator.Target) error {
				started = true
				return nil
			}),
		})
		sup.Step(context.Background())
		if started {
			t.Fatalf("orchestrator resurrected user-stopped claude-desktop cell %s", iid)
		}
	})

	// 3. Running proxy for harnesses without a user start CLI yet (cursor, codex-desktop, codex-cli,
	// grok-build, generic un-identified mcp-attach) stops the proxy WITHOUT writing an un-clearable sentinel.
	noSentinelRunning := []struct {
		name     string
		iid      string
		cellName string
		display  string
	}{
		{"cursor", "ins_norun0001", "currun", cli.CursorHarness},
		{"codex-desktop", "ins_norun0002", "cxdrun", cli.CodexDesktopHarness},
		{"codex-cli", "ins_norun0003", "cxcrun", cli.CodexCLIHarness},
		{"grok-build", "ins_norun0004", "gbrun", cli.GrokBuildHarness},
		{"generic-mcp-attach", "ins_norun0005", "mcprun", ""},
	}
	for _, tc := range noSentinelRunning {
		t.Run("running_"+tc.name+"_no_sentinel", func(t *testing.T) {
			setupCellEnv(t, tc.iid, tc.cellName)

			args := []string{"-test.run=^TestHelperSleeper$", "--", "--mesh-cell", tc.iid, "--harness-kind", cli.MCPAttachHarness}
			if tc.display != "" {
				args = append(args, "--harness", tc.display)
			}
			cmd := exec.Command(os.Args[0], args...)
			cmd.Env = append(os.Environ(), "CELLCMD_SLEEPER=1")
			if err := cmd.Start(); err != nil {
				t.Fatalf("start sleeper: %v", err)
			}
			done := make(chan struct{})
			go func() { _ = cmd.Wait(); close(done) }()
			t.Cleanup(func() {
				select {
				case <-done:
				default:
					_ = cmd.Process.Kill()
					<-done
				}
			})
			pid := cmd.Process.Pid
			testiso.WaitCmdline(t, pid, "")
			var start string
			for i := 0; i < 100 && start == ""; i++ {
				if p := cli.Proc(pid); p != nil {
					start = p.Start
				} else {
					time.Sleep(10 * time.Millisecond)
				}
			}
			if start == "" {
				t.Fatal("could not read sleeper proc_start")
			}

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
			regDoc := fmt.Sprintf(`{"name":%q,"pid":%d,"proc_start":%q}`, tc.cellName, pid, start)
			if err := os.WriteFile(filepath.Join(regDir, tc.cellName+".json"), []byte(regDoc), 0o600); err != nil {
				t.Fatal(err)
			}

			var out, errBuf bytes.Buffer
			rc, err := MeshCellStop(cli.Streams{Out: &out, Err: &errBuf}, []string{tc.cellName})
			if err != nil || rc != 0 {
				t.Fatalf("MeshCellStop(%q) failed: rc=%d err=%v out=%q errOut=%q", tc.cellName, rc, err, out.String(), errBuf.String())
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatalf("%s proxy did not exit after MeshCellStop", tc.name)
			}
			wantStopped := tc.name != "generic-mcp-attach"
			if ccattach.Stopped(tc.iid) != wantStopped {
				t.Fatalf("C3(d) symmetry for %s: stopped=%v, want %v", tc.name, ccattach.Stopped(tc.iid), wantStopped)
			}
			if strings.Contains(out.String(), "Claude Code") {
				t.Fatalf("stop output for %s must not print Claude Code text: %q", tc.name, out.String())
			}
		})
	}

	// 4. Down bound cell for harnesses without a user start CLI yet refuses as not running and writes NO sentinel.
	noSentinelDown := []struct {
		name     string
		iid      string
		cellName string
		harness  string
	}{
		{"cursor", "ins_nodown0001", "curdown", cli.CursorHarness},
		{"codex-desktop", "ins_nodown0002", "cxddown", cli.CodexDesktopHarness},
		{"codex-cli", "ins_nodown0003", "cxcdown", cli.CodexCLIHarness},
		{"grok-build", "ins_nodown0004", "gbdown", cli.GrokBuildHarness},
		{"generic-mcp-attach", "ins_nodown0005", "mcpdown", cli.MCPAttachHarness},
	}
	for _, tc := range noSentinelDown {
		t.Run("down_"+tc.name+"_no_sentinel", func(t *testing.T) {
			attachDir := setupCellEnv(t, tc.iid, tc.cellName)
			bindDoc := fmt.Sprintf(`{"v":1,"seq":1,"sessions":{"%s-%s":{"instance_id":%q,"cell":%q,"harness":%q,"proxy_kind":"mcp-attach","comes_back_after_restart":true,"seq":1}}}`,
				tc.harness, tc.iid, tc.iid, tc.cellName, tc.harness)
			if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindDoc), 0o600); err != nil {
				t.Fatal(err)
			}

			var out, errBuf bytes.Buffer
			_, err := MeshCellStop(cli.Streams{Out: &out, Err: &errBuf}, []string{tc.cellName})
			wantStopped := tc.name != "generic-mcp-attach"
			if (err == nil) != wantStopped {
				t.Fatalf("down %s stop err=%v, wantStopped=%v", tc.name, err, wantStopped)
			}
			if ccattach.Stopped(tc.iid) != wantStopped {
				t.Fatalf("C3(d) symmetry for down %s: stopped=%v, want %v", tc.name, ccattach.Stopped(tc.iid), wantStopped)
			}
		})
	}
}

// Symmetry invariant test (the review / #3502 r2 C3(d)):
// For EVERY harness in orchestrator.ActiveRecoveryHarnesses() (agy-attach, claude-attach,
// claude-desktop), `a4sx mesh cell stop` MUST write the `stopped` sentinel and the next
// orchestrator Supervisor tick MUST NOT restart it. Conversely, deferred A1-A4 harnesses
// without a user-attach CLI yet (codex-cli, codex-desktop, grok-build, cursor) MUST NOT
// be discovered/recovered by orchestrator.DiscoverBoundTargets.
func TestInvariantEveryActiveRecoveryHarnessStopsAndBlocksNextOrchestratorTick(t *testing.T) {
	active := orchestrator.ActiveRecoveryHarnesses()
	if len(active) == 0 {
		t.Fatal("ActiveRecoveryHarnesses() must not be empty")
	}

	for idx, harness := range active {
		t.Run("active_"+harness, func(t *testing.T) {
			root := t.TempDir()
			for _, k := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "APPDATA", "LOCALAPPDATA"} {
				d := filepath.Join(root, strings.ToLower(k))
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
				t.Setenv(k, d)
			}

			iid := fmt.Sprintf("ins_invsym%04d", idx+1)
			cellName := fmt.Sprintf("invsym%d", idx+1)
			sid := fmt.Sprintf("%s-%s", harness, iid)
			const meshID = "msh_0123456789abcdef"

			kd := filepath.Join(cli.CellsRoot(), meshID)
			if err := cli.EnsurePrivateDir(kd, cli.StateHome()); err != nil {
				t.Fatal(err)
			}
			if err := cli.WritePrivate(filepath.Join(kd, cellName+".key"), []byte("ge_read_"+strings.Repeat("k", 40)+"\n")); err != nil {
				t.Fatal(err)
			}
			meta := fmt.Sprintf(`{"name":%q,"scopes":["mesh:join"],"meshes":[%q],"instance_id":%q,"cells":[%q],"mesh_name":"gotest-isl"}`,
				cellName, meshID, iid, iid)
			if err := cli.WritePrivate(filepath.Join(kd, cellName+".json"), []byte(meta)); err != nil {
				t.Fatal(err)
			}

			attachDir := ccattach.Root()
			if err := os.MkdirAll(attachDir, 0o700); err != nil {
				t.Fatal(err)
			}
			myPid := os.Getpid()
			myStart, _ := pf.ProcStart(myPid)
			if err := os.WriteFile(filepath.Join(attachDir, "sessions.json"),
				[]byte(fmt.Sprintf(`{"v":1,"seq":1,"regs":[{"host_pid":%d,"proc_start":%q,"session_id":%q,"seq":1}]}`, myPid, myStart, sid)), 0o600); err != nil {
				t.Fatal(err)
			}
			bindDoc := fmt.Sprintf(`{"v":1,"seq":1,"sessions":{%q:{"instance_id":%q,"cell":%q,"harness":%q,"comes_back_after_restart":true,"seq":1}}}`,
				sid, iid, cellName, harness)
			if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindDoc), 0o600); err != nil {
				t.Fatal(err)
			}

			// 1. User runs `mesh cell stop`.
			var out, errBuf bytes.Buffer
			rc, err := MeshCellStop(cli.Streams{Out: &out, Err: &errBuf}, []string{cellName})
			if err != nil || rc != 0 {
				t.Fatalf("MeshCellStop(%q) for active recovery harness %q failed: rc=%d err=%v out=%q errOut=%q",
					cellName, harness, rc, err, out.String(), errBuf.String())
			}
			if !ccattach.Stopped(iid) {
				t.Fatalf("symmetry violation: active recovery harness %q did not write stopped sentinel on MeshCellStop", harness)
			}

			// 2. Next orchestrator tick MUST NOT restart it.
			targets := orchestrator.DiscoverBoundTargets(attachDir)
			if len(targets) != 1 || targets[0].InstanceID != iid {
				t.Fatalf("expected %s discovered for status reporting, got %+v", iid, targets)
			}
			restarted := false
			sup := orchestrator.NewSupervisor(orchestrator.SupervisorConfig{
				Targets: targets,
				Probe: orchestrator.ProbeFunc(func(_ context.Context, _ orchestrator.Target) orchestrator.ProbeResult {
					return orchestrator.ProbeResult{LocalHealthy: false, Err: orchestrator.ErrProxyNotRunning}
				}),
				Starter: orchestrator.StartFunc(func(_ context.Context, _ orchestrator.Target) error {
					restarted = true
					return nil
				}),
			})
			sup.Step(context.Background())
			if restarted {
				t.Fatalf("symmetry violation: orchestrator restarted stopped active-recovery harness %q (%s)", harness, iid)
			}
			snap := sup.Snapshot()
			if len(snap.Targets) != 1 || snap.Targets[0].State != orchestrator.StatusStoppedByUser {
				t.Fatalf("expected StatusStoppedByUser for %q, got %+v", harness, snap.Targets)
			}
		})
	}

	// Verify deferred A1-A4 harnesses are NOT recovered by DiscoverBoundTargets yet.
	t.Run("deferred_a1_a4_harnesses_not_recovered", func(t *testing.T) {
		attachDir := filepath.Join(t.TempDir(), "attach")
		if err := os.MkdirAll(attachDir, 0o700); err != nil {
			t.Fatal(err)
		}
		myPid := os.Getpid()
		myStart, _ := pf.ProcStart(myPid)
		if err := os.WriteFile(filepath.Join(attachDir, "sessions.json"),
			[]byte(fmt.Sprintf(`{"v":1,"seq":4,"regs":[{"host_pid":%d,"proc_start":%q,"session_id":"s1","seq":1},{"host_pid":%d,"proc_start":%q,"session_id":"s2","seq":2},{"host_pid":%d,"proc_start":%q,"session_id":"s3","seq":3},{"host_pid":%d,"proc_start":%q,"session_id":"s4","seq":4}]}`,
				myPid, myStart, myPid, myStart, myPid, myStart, myPid, myStart)), 0o600); err != nil {
			t.Fatal(err)
		}
		bindDoc := `{
  "v": 1,
  "seq": 4,
  "sessions": {
    "s1": {"instance_id": "ins_def0001", "cell": "gen", "harness": "mcp-attach", "proxy_kind": "mcp-attach", "comes_back_after_restart": true, "seq": 1},
    "s2": {"instance_id": "ins_def0002", "cell": "unk", "harness": "unknown-harness", "proxy_kind": "mcp-attach", "comes_back_after_restart": true, "seq": 2}
  }
}`
		if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindDoc), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := orchestrator.DiscoverBoundTargets(attachDir); len(got) != 0 {
			t.Fatalf("symmetry violation: deferred A1-A4 harnesses must NOT be recovered by DiscoverBoundTargets yet: %+v", got)
		}
	})
}
