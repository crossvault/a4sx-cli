package cdplugin

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestCDPluginMCPForgottenCellError(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", home)
	t.Setenv("LOCALAPPDATA", home)

	attachDir, err := ccattach.Dir()
	if err != nil {
		t.Fatalf("ccattach.Dir: %v", err)
	}
	const (
		sid      = "cd-sess-forget-1"
		iid      = "ins_cdforget0001"
		cellName = "alpha"
	)
	cell := ccattach.Entry{Name: cellName, InstanceID: iid, MeshID: "msh_0123456789abcdef0123456789abcdef", Harness: cli.MCPAttachHarness}
	if _, err := ccattach.Bind(sid, cell, home, &ccattach.Host{Pid: os.Getpid(), Start: cli.Proc(os.Getpid()).Start}, nil); err != nil {
		t.Fatalf("ccattach.Bind: %v", err)
	}
	if _, err := ccattach.UnbindForgottenCellInDir(attachDir, iid, cellName); err != nil {
		t.Fatalf("UnbindForgottenCellInDir: %v", err)
	}

	wantNotice := "This session is no longer the mesh cell «alpha»: it was removed from the mesh on this computer. Mesh messages and mesh tools won't work here any more. Carry on as a normal session."

	for _, tool := range []string{"a4sx_mesh_read_inbox", "a4sx_mesh_list_peers", "a4sx_mesh_send_message", "a4sx_mesh_status"} {
		args := map[string]any{}
		if tool == "a4sx_mesh_send_message" {
			args = map[string]any{"to": "peer", "text": "hello"}
		}
		req := map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params":  map[string]any{"name": tool, "arguments": args},
		}
		rawReq, _ := json.Marshal(req)
		var respBuf bytes.Buffer
		if err := ServeMCP(bytes.NewReader(append(rawReq, '\n')), &respBuf, MCPOpts{
			AttachDir: attachDir,
			CellIID:   iid,
		}); err != nil {
			t.Fatalf("ServeMCP(%s): %v", tool, err)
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
			t.Fatalf("unmarshal %s: %v", tool, err)
		}
		if !env.Result.IsError || len(env.Result.Content) == 0 {
			t.Fatalf("expected isError=true for %s, got %s", tool, respBuf.String())
		}
		var body map[string]any
		if err := json.Unmarshal([]byte(env.Result.Content[0].Text), &body); err != nil {
			t.Fatalf("unmarshal body %s: %v", tool, err)
		}
		if body["error"] != "cell_forgotten" || body["message"] != wantNotice {
			t.Fatalf("%s body = %v, want error=cell_forgotten message=%q", tool, body, wantNotice)
		}
	}
}
