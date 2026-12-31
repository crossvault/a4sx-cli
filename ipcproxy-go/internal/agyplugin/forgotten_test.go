package agyplugin

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestAgyPluginForgottenHookOnceMCPAndReattach(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", home)
	t.Setenv("LOCALAPPDATA", home)
	t.Setenv(EnvAgyVersion, MinHookAgyVersion)

	attachDir, err := ccattach.Dir()
	if err != nil {
		t.Fatalf("ccattach.Dir: %v", err)
	}
	myStart := cli.Proc(os.Getpid()).Start
	if myStart == "" || myStart == "0" {
		myStart = "12345"
	}
	host := HostIdentity{PID: os.Getpid(), Start: myStart}

	const (
		convID   = "11111111-2222-3333-4444-555555555555"
		iid      = "ins_agyforget0001"
		cellName = "alpha"
	)

	// 1. Register conversation and bind it to cell "alpha".
	if !RegisterSession(attachDir, host, convID, home, "startup", false) {
		t.Fatalf("RegisterSession returned false")
	}
	cell := ccattach.Entry{Name: cellName, InstanceID: iid, MeshID: "msh_0123456789abcdef0123456789abcdef", MeshName: "Team", Harness: cli.AgyAttachHarness}
	if _, err := ccattach.Bind(convID, cell, home, &ccattach.Host{Pid: host.PID, Start: host.Start}, nil); err != nil {
		t.Fatalf("ccattach.Bind: %v", err)
	}

	// 2. Forget the cell.
	if _, err := ccattach.UnbindForgottenCellInDir(attachDir, iid, cellName); err != nil {
		t.Fatalf("UnbindForgottenCellInDir: %v", err)
	}

	wantNotice := "This session is no longer the mesh cell «alpha»: it was removed from the mesh on this computer. Mesh messages and mesh tools won't work here any more. Carry on as a normal session."

	// 3. First SessionStart hook delivers notice once; second hook is silent.
	hookPayload := `{"conversation_id":"` + convID + `","antigravity_version":"` + MinHookAgyVersion + `","source":"startup"}`
	var out1 bytes.Buffer
	if rc := RunSessionStartWithOutput(attachDir, host, strings.NewReader(hookPayload), &out1); rc != 0 {
		t.Fatalf("first RunSessionStartWithOutput rc=%d", rc)
	}
	if strings.TrimSpace(out1.String()) != wantNotice {
		t.Fatalf("first hook stdout = %q, want %q", strings.TrimSpace(out1.String()), wantNotice)
	}
	var out2 bytes.Buffer
	if rc := RunSessionStartWithOutput(attachDir, host, strings.NewReader(hookPayload), &out2); rc != 0 {
		t.Fatalf("second RunSessionStartWithOutput rc=%d", rc)
	}
	if strings.TrimSpace(out2.String()) != "" {
		t.Fatalf("second hook stdout = %q, want empty", out2.String())
	}

	// 4. MCP tool calls after forget return cell_forgotten error with exact notice.
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"send_message", map[string]any{"to": "peer", "text": "hello"}},
		{"a4sx_mesh_send_message", map[string]any{"to": "peer", "text": "hello"}},
		{"list_peers", map[string]any{}},
		{"a4sx_mesh_list_peers", map[string]any{}},
		{"status", map[string]any{}},
		{"read_message", map[string]any{"msg_id": "m1"}},
	} {
		req := map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params":  map[string]any{"name": tc.tool, "arguments": tc.args},
		}
		rawReq, _ := json.Marshal(req)
		var respBuf bytes.Buffer
		if err := ServeMCP(bytes.NewReader(append(rawReq, '\n')), &respBuf, MCPOpts{
			AttachDir: attachDir,
			Host:      host,
			Aliases:   true,
		}); err != nil {
			t.Fatalf("ServeMCP(%s): %v", tc.tool, err)
		}
		var env struct {
			Result struct {
				IsError bool `json:"isError"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(respBuf.Bytes()), &env); err != nil {
			t.Fatalf("unmarshal MCP response for %s: %v (%s)", tc.tool, err, respBuf.String())
		}
		if !env.Result.IsError || len(env.Result.Content) == 0 {
			t.Fatalf("expected isError=true for %s, got %s", tc.tool, respBuf.String())
		}
		var body map[string]any
		if err := json.Unmarshal([]byte(env.Result.Content[0].Text), &body); err != nil {
			t.Fatalf("unmarshal tool error body for %s: %v", tc.tool, err)
		}
		if body["error"] != "cell_forgotten" || body["message"] != wantNotice {
			t.Fatalf("tool %s body = %v, want error=cell_forgotten message=%q", tc.tool, body, wantNotice)
		}
	}

	// 5. Re-attaching clears the stale tombstone.
	newCell := ccattach.Entry{Name: "beta", InstanceID: "ins_agyforget0002", MeshID: "msh_0123456789abcdef0123456789abcdef", MeshName: "Team", Harness: cli.AgyAttachHarness}
	if _, err := ccattach.Bind(convID, newCell, home, &ccattach.Host{Pid: host.PID, Start: host.Start}, nil); err != nil {
		t.Fatalf("re-Bind: %v", err)
	}
	if _, ok := ccattach.LookupForgotten(attachDir, convID); ok {
		t.Fatalf("expected forgotten tombstone cleared after re-attach")
	}
}
