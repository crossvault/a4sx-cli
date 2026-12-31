package ccplugin

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestCCPluginForgottenHookOnceMCPAndReattach(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", home)
	t.Setenv("LOCALAPPDATA", home)

	myStart := cli.Proc(os.Getpid()).Start
	if myStart == "" || myStart == "0" {
		myStart = "12345"
	}
	origHost := findHostFunc
	t.Cleanup(func() { findHostFunc = origHost })
	findHostFunc = func() (HostIdentity, bool) {
		return HostIdentity{PID: os.Getpid(), Start: myStart}, true
	}

	d, err := EnsureAttachDir()
	if err != nil {
		t.Fatalf("EnsureAttachDir: %v", err)
	}
	const (
		sid      = "cc-sess-forget-1"
		iid      = "ins_ccforget0001"
		cellName = "alpha"
	)

	// 1. Register session via session-start hook and bind it to cell "alpha".
	payload := `{"session_id":"` + sid + `","source":"startup","cwd":"` + strings.ReplaceAll(home, `\`, `\\`) + `"}`
	var out0 bytes.Buffer
	if rc := RunHook([]string{"session-start"}, strings.NewReader(payload), &out0); rc != 0 {
		t.Fatalf("initial session-start rc=%d", rc)
	}
	cell := ccattach.Entry{Name: cellName, InstanceID: iid, MeshID: "msh_0123456789abcdef0123456789abcdef", MeshName: "Team"}
	if _, err := ccattach.Bind(sid, cell, home, &ccattach.Host{Pid: os.Getpid(), Start: myStart}, nil); err != nil {
		t.Fatalf("ccattach.Bind: %v", err)
	}

	// 2. Forget the cell -> unbinds bindings.json + writes tombstone.
	unbound, err := ccattach.UnbindForgottenCellInDir(d, iid, cellName)
	if err != nil || len(unbound) != 1 || unbound[0] != sid {
		t.Fatalf("UnbindForgottenCellInDir = (%v, %v), want [%s]", unbound, err, sid)
	}

	wantNotice := "This session is no longer the mesh cell «alpha»: it was removed from the mesh on this computer. Mesh messages and mesh tools won't work here any more. Carry on as a normal session."

	// 3. First hook after forget delivers exact approved notice once.
	var out1 bytes.Buffer
	if rc := RunHook([]string{"session-start"}, strings.NewReader(payload), &out1); rc != 0 {
		t.Fatalf("first post-forget hook rc=%d", rc)
	}
	if strings.TrimSpace(out1.String()) != wantNotice {
		t.Fatalf("first post-forget hook stdout = %q, want %q", strings.TrimSpace(out1.String()), wantNotice)
	}

	// 4. Second hook after forget is silent.
	var out2 bytes.Buffer
	if rc := RunHook([]string{"session-start"}, strings.NewReader(payload), &out2); rc != 0 {
		t.Fatalf("second post-forget hook rc=%d", rc)
	}
	if strings.TrimSpace(out2.String()) != "" {
		t.Fatalf("second post-forget hook stdout = %q, want empty", out2.String())
	}

	// 5. MCP tool calls after forget return exact approved notice as error.
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"send_message", map[string]any{"to": "peer", "text": "hello"}},
		{"read_message", map[string]any{"msg_id": "m1"}},
		{"list_peers", map[string]any{}},
		{"status", map[string]any{}},
	} {
		got, isErr := callCCTool(tc.tool, tc.args)
		if !isErr || got != wantNotice {
			t.Fatalf("callCCTool(%s) = (%q, %v), want (%q, true)", tc.tool, got, isErr, wantNotice)
		}
	}

	// 6. Re-attaching clears the stale tombstone.
	newCell := ccattach.Entry{Name: "beta", InstanceID: "ins_ccforget0002", MeshID: "msh_0123456789abcdef0123456789abcdef", MeshName: "Team"}
	if _, err := ccattach.Bind(sid, newCell, home, &ccattach.Host{Pid: os.Getpid(), Start: myStart}, nil); err != nil {
		t.Fatalf("re-Bind: %v", err)
	}
	if _, ok := ccattach.LookupForgotten(d, sid); ok {
		t.Fatalf("expected forgotten tombstone cleared on re-attach")
	}
}
