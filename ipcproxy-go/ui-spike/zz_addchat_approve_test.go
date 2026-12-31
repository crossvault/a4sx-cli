package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// The a4sx answer for a chat that isn't approved yet, through the real Go part and the real page script.
func TestAddChatWaitsForTheApproval(t *testing.T) {
	opened := ""
	r := &status.ActionRunner{CLI: status.Amdx{Bin: "a4sx"},
		OpenURLFn: func(u string) error { opened = u; return nil },
		RunCmd: func(context.Context, []string) (status.CommandOutput, error) {
			return status.CommandOutput{Stdout: []byte(`{"v":1,"state":"approve_in_browser","verification_url":"https://session-exchange.com/meshes/claim#clm_0123456789abcdef","user_code":"W4X9-R2T5","expires_in":599,"plugin_loaded":true}`)}, nil
		}}
	res := status.AddOpenChat(context.Background(), r, status.AddChatRequest{PID: "1001", SessionID: "cc-sess-0001",
		Harness: "claude-code", MeshID: "msh_1234567890abcdef", CellName: "website"})
	b, _ := json.Marshal(res)
	t.Logf("result: %s", b)
	t.Logf("browser opened: %v", opened != "")
	if res.Added {
		t.Error("Added is true although nobody has approved")
	}
	if !strings.Contains(string(b), "W4X9-R2T5") {
		t.Error("the code the person has to compare isn't in the result")
	}
	src := appJS(t)
	runJS(t, "zz_addchat_test.js", "/*APP*/", jsPart(t, src, "async function handleAddOpenChat(", "\n}\n")+"\n}\n", "/*RES*/", string(b))
}
