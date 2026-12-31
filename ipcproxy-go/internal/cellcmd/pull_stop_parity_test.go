package cellcmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// TestStopDetachForgetAllFivePullHarnesses verifies Boundary B end to end across all 5
// pull-only harnesses (cursor, codex, opencode, chatgpt, grok):
//  1. `cli.RunningCells()` classifies the live mcp-attach proxy with exact HarnessKind/HarnessDisplay.
//  2. `MeshCellStop` terminates the verified proxy cleanly with non-Claude-Code output.
//  3. `Detach` cleanly removes `<harness>-<iid>` from `bindings.json`.
//  4. `MeshCellForget` / `ccattach.UnbindForgottenCellInDir` removes `<harness>-<iid>`
//     (including synthetic-prefix-only bindings), writes a forgotten tombstone, and purges MCP inbox.
func TestStopDetachForgetAllFivePullHarnesses(t *testing.T) {
	cases := []struct {
		harness  string
		iid      string
		cellName string
	}{
		{cli.CursorHarness, "ins_pullstop000001", "curstop"},
		{cli.CodexHarness, "ins_pullstop000002", "cdxstop"},
		{cli.OpenCodeHarness, "ins_pullstop000003", "ocstop"},
		{cli.ChatGPTHarness, "ins_pullstop000004", "cgstop"},
		{cli.GrokHarness, "ins_pullstop000005", "grkstop"},
	}
	for _, tc := range cases {
		t.Run(tc.harness, func(t *testing.T) {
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
			if err := cli.WritePrivate(filepath.Join(kd, tc.cellName+".key"), []byte("ge_read_"+strings.Repeat("k", 40)+"\n")); err != nil {
				t.Fatal(err)
			}
			meta := fmt.Sprintf(`{"name":%q,"scopes":["mesh:join"],"meshes":[%q],"instance_id":%q,"cells":[%q],"mesh_name":"gotest-isl"}`,
				tc.cellName, meshID, tc.iid, tc.iid)
			if err := cli.WritePrivate(filepath.Join(kd, tc.cellName+".json"), []byte(meta)); err != nil {
				t.Fatal(err)
			}

			// 1. Start helper process with exact attachcmd mcp-attach flags.
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSleeper$", "--",
				"--mesh-cell", tc.iid, "--harness-kind", cli.MCPAttachHarness, "--harness", tc.harness)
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

			attachDir, err := ccattach.Dir()
			if err != nil {
				t.Fatal(err)
			}
			sid := tc.harness + "-" + tc.iid
			bindDoc := fmt.Sprintf(`{"v":1,"seq":1,"sessions":{%q:{"instance_id":%q,"cell":%q,"harness":%q,"proxy_kind":"mcp-attach","seq":1}}}`,
				sid, tc.iid, tc.cellName, tc.harness)
			if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindDoc), 0o600); err != nil {
				t.Fatal(err)
			}

			// Verify cli.RunningCells classification.
			var matched *cli.RunningCell
			for _, r := range cli.RunningCells() {
				if r.InstanceID == tc.iid {
					r := r
					matched = &r
					break
				}
			}
			if matched == nil || !matched.Attached || matched.Why != "" || matched.HarnessKind != cli.MCPAttachHarness || matched.HarnessDisplay != tc.harness {
				t.Fatalf("RunningCells mismatch for %s: %+v", tc.harness, matched)
			}

			// 2. MeshCellStop cleanly terminates the proxy.
			var out, errBuf bytes.Buffer
			rc, err := MeshCellStop(cli.Streams{Out: &out, Err: &errBuf}, []string{tc.cellName})
			if err != nil || rc != 0 {
				t.Fatalf("MeshCellStop(%s) failed: rc=%d err=%v out=%q err=%q", tc.harness, rc, err, out.String(), errBuf.String())
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatalf("%s proxy did not exit after MeshCellStop", tc.harness)
			}
			if strings.Contains(out.String(), "Claude Code") {
				t.Fatalf("stop output for %s must not mention Claude Code: %q", tc.harness, out.String())
			}

			// 3. Detach cleanly removes the <harness>-<iid> binding.
			out.Reset()
			errBuf.Reset()
			rc, err = Detach(cli.Streams{Out: &out, Err: &errBuf}, []string{"--as", tc.cellName, "--json"})
			if err != nil || rc != 0 {
				t.Fatalf("Detach(%s) failed: rc=%d err=%v out=%q err=%q", tc.harness, rc, err, out.String(), errBuf.String())
			}
			var detachResp map[string]any
			if err := json.Unmarshal(out.Bytes(), &detachResp); err != nil {
				t.Fatalf("decode detach json: %v (%q)", err, out.String())
			}
			if detachResp["detached"] != true || detachResp["removed_bindings"] != float64(1) {
				t.Fatalf("unexpected detach response for %s: %v", tc.harness, detachResp)
			}
			if ccattach.ReadBindings(attachDir).Get(sid) != nil {
				t.Fatalf("binding %q still present after Detach", sid)
			}

			// 4. Re-seed synthetic-prefix-only binding (missing instance_id field) + MCP inbox, verify Forget cleans both.
			syntheticOnly := fmt.Sprintf(`{"v":1,"seq":2,"sessions":{%q:{"instance_id":"","cell":%q,"harness":%q,"proxy_kind":"mcp-attach","seq":2}}}`,
				sid, tc.cellName, tc.harness)
			if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(syntheticOnly), 0o600); err != nil {
				t.Fatal(err)
			}
			inbox, err := proxy.NewMCPInbox(proxy.MCPInboxDir(cli.StateHome()), tc.iid)
			if err != nil {
				t.Fatal(err)
			}
			if err := inbox.Append(proxy.MCPInboxMessage{MsgID: "01TESTFORGET.L1", From: "peer", To: tc.cellName, Body: "hi"}); err != nil {
				t.Fatal(err)
			}
			out.Reset()
			errBuf.Reset()
			rc, err = MeshCellForget(cli.Streams{Out: &out, Err: &errBuf}, []string{tc.cellName})
			if err != nil || rc != 0 {
				t.Fatalf("MeshCellForget(%s) failed: rc=%d err=%v out=%q err=%q", tc.harness, rc, err, out.String(), errBuf.String())
			}
			if ccattach.ReadBindings(attachDir).Get(sid) != nil {
				t.Fatalf("binding %q still present after MeshCellForget", sid)
			}
			if _, ok := ccattach.LookupForgotten(attachDir, sid); !ok {
				t.Fatalf("expected forgotten tombstone for %q after MeshCellForget", sid)
			}
			if _, err := os.Lstat(filepath.Join(proxy.MCPInboxDir(cli.StateHome()), tc.iid+".json")); !os.IsNotExist(err) {
				t.Fatalf("expected MCP inbox purged for %s, err=%v", tc.harness, err)
			}
		})
	}
}
