package cellcmd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
)

func TestMeshCellForgetUnbindsLiveSessionAndWritesTombstone(t *testing.T) {
	root := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "LOCALAPPDATA", "APPDATA"} {
		d := filepath.Join(root, strings.ToLower(k))
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv(k, d)
	}

	const (
		cellName = "alpha"
		iid      = "ins_forgetcmd0001"
		meshID   = "msh_0123456789abcdef0123456789abcdef"
		sid      = "sess-live-alpha"
	)

	// 1. Seed cell key + sidecar + cells.json (as default cell).
	keyDir := filepath.Join(cli.CellsRoot(), meshID)
	if err := pf.MkdirAllPrivate(keyDir); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(keyDir, cellName+".key")
	sidecarPath := filepath.Join(keyDir, cellName+".json")
	if err := cli.WritePrivate(keyPath, []byte("ge_read_"+strings.Repeat("k", 40)+"\n")); err != nil {
		t.Fatal(err)
	}
	sidecar := `{"name":"alpha","scopes":["mesh:join"],"meshes":["msh_0123456789abcdef0123456789abcdef"],"instance_id":"ins_forgetcmd0001","cells":["ins_forgetcmd0001"],"mesh_name":"Team"}`
	if err := cli.WritePrivate(sidecarPath, []byte(sidecar+"\n")); err != nil {
		t.Fatal(err)
	}
	cell := cli.Cell{
		StoredCell: cli.StoredCell{
			Name:        cellName,
			InstanceID:  iid,
			MeshID:      meshID,
			MeshName:    "Team",
			HasMeshName: true,
			Key:         keyPath,
		},
	}
	if err := cli.SaveCellsList(cli.CellList{Default: iid, Cells: []cli.Cell{cell}}); err != nil {
		t.Fatalf("SaveCellsList: %v", err)
	}

	// 2. Seed live session in sessions.json, binding in bindings.json, message store, and stop mark.
	attachDir, err := ccattach.Dir()
	if err != nil {
		t.Fatalf("ccattach.Dir: %v", err)
	}
	host := &ccattach.Host{Pid: os.Getpid(), Start: cli.Proc(os.Getpid()).Start}
	if err := ccattach.Register(host, sid, "startup", root); err != nil {
		t.Fatalf("Register: %v", err)
	}
	entry := ccattach.Entry{Name: cellName, InstanceID: iid, MeshID: meshID, MeshName: "Team"}
	if _, err := ccattach.Bind(sid, entry, root, host, nil); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	ccattach.StopMarkInDir(attachDir, iid, true)
	msgStore := agyattach.NewStore(attachDir, iid)
	if _, err := msgStore.Put(agyattach.StoredMessage{MsgID: "m1", From: "peer", Body: "hi"}); err != nil {
		t.Fatalf("msgStore.Put: %v", err)
	}

	started := filepath.Join(cli.StateA4sx(), "agents", cellName, "state", cli.CellLastStartFile)
	if err := os.MkdirAll(filepath.Dir(started), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(started, []byte(`{"v":1,"cells":{"ins_forgetcmd0001":{"cwd":"/work"}}}`)); err != nil {
		t.Fatal(err)
	}

	// 3. Run `mesh cell forget alpha`.
	var out, errBuf bytes.Buffer
	rc, err := MeshCellForget(cli.Streams{Out: &out, Err: &errBuf}, []string{cellName})
	if err != nil || rc != 0 {
		t.Fatalf("MeshCellForget: rc=%d err=%v out=%q stderr=%q", rc, err, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "Forgot the cell «alpha»") {
		t.Fatalf("stdout = %q, want forgot confirmation", out.String())
	}
	if !strings.Contains(out.String(), "It was the default cell") {
		t.Fatalf("stdout = %q, want default cell notice", out.String())
	}

	// 4. Key, sidecar, last start, stop mark, and message store are gone.
	for _, p := range []string{keyPath, sidecarPath, started} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed, err=%v", p, err)
		}
	}
	if ccattach.StoppedInDir(attachDir, iid) {
		t.Fatalf("expected stop mark cleared")
	}

	// 5. Binding cleared from bindings.json while live session remains in sessions.json (unattached).
	if gotSID, bd := ccattach.Resolve(ccattach.ReadSessions(attachDir), ccattach.ReadBindings(attachDir), host); gotSID != "" || bd != nil {
		t.Fatalf("expected unattached session after forget, got sid=%q bd=%v", gotSID, bd)
	}
	if regs := ccattach.ReadSessions(attachDir).Regs; len(regs) == 0 || ccattach.RegSID(regs[len(regs)-1]) != sid {
		t.Fatalf("expected live session to remain in sessions.json, got %+v", regs)
	}

	// 6. One-shot forgotten notice is recorded and matches approved text.
	wantNotice := "This session is no longer the mesh cell «alpha»: it was removed from the mesh on this computer. Mesh messages and mesh tools won't work here any more. Carry on as a normal session."
	if got, ok := ccattach.ConsumeForgottenNotice(attachDir, sid); !ok || got != wantNotice {
		t.Fatalf("ConsumeForgottenNotice = (%q, %v), want (%q, true)", got, ok, wantNotice)
	}
	if got, ok := ccattach.ConsumeForgottenNotice(attachDir, sid); ok || got != "" {
		t.Fatalf("second ConsumeForgottenNotice = (%q, %v), want silent", got, ok)
	}
	if got, ok := ccattach.LookupForgotten(attachDir, sid); !ok || got != wantNotice {
		t.Fatalf("LookupForgotten = (%q, %v), want (%q, true)", got, ok, wantNotice)
	}
}

func TestMeshCellForgetPurgesAllHarnessPrefixesSentinelAndMCPInbox(t *testing.T) {
	cases := []struct {
		prefix   string
		harness  string
		iid      string
		cellName string
	}{
		{"claude-desktop-", cli.ClaudeDesktopHarness, "ins_fgcd000001", "fgcd"},
		{"codex-cli-", cli.CodexCLIHarness, "ins_fgcxc00002", "fgcxc"},
		{"codex-desktop-", cli.CodexDesktopHarness, "ins_fgcxd00003", "fgcxd"},
		{"grok-build-", cli.GrokBuildHarness, "ins_fggb000004", "fggb"},
		{"cursor-", cli.CursorHarness, "ins_fgcur00005", "fgcur"},
	}

	for _, tc := range cases {
		t.Run(tc.harness, func(t *testing.T) {
			root := t.TempDir()
			for _, k := range []string{"HOME", "USERPROFILE", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "LOCALAPPDATA", "APPDATA"} {
				d := filepath.Join(root, strings.ToLower(k))
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
				t.Setenv(k, d)
			}

			const meshID = "msh_0123456789abcdef0123456789abcdef"
			keyDir := filepath.Join(cli.CellsRoot(), meshID)
			if err := pf.MkdirAllPrivate(keyDir); err != nil {
				t.Fatal(err)
			}
			keyPath := filepath.Join(keyDir, tc.cellName+".key")
			sidecarPath := filepath.Join(keyDir, tc.cellName+".json")
			if err := cli.WritePrivate(keyPath, []byte("ge_read_"+strings.Repeat("k", 40)+"\n")); err != nil {
				t.Fatal(err)
			}
			sidecar := `{"name":"` + tc.cellName + `","scopes":["mesh:join"],"meshes":["` + meshID + `"],"instance_id":"` + tc.iid + `","cells":["` + tc.iid + `"],"mesh_name":"Team"}`
			if err := cli.WritePrivate(sidecarPath, []byte(sidecar+"\n")); err != nil {
				t.Fatal(err)
			}
			if err := cli.SaveCellsList(cli.CellList{Cells: []cli.Cell{{
				StoredCell: cli.StoredCell{
					Name:        tc.cellName,
					InstanceID:  tc.iid,
					MeshID:      meshID,
					MeshName:    "Team",
					HasMeshName: true,
					Key:         keyPath,
				},
			}}}); err != nil {
				t.Fatal(err)
			}

			attachDir, err := ccattach.Dir()
			if err != nil {
				t.Fatal(err)
			}
			sid := tc.prefix + tc.iid
			bindDoc := `{"v":1,"seq":1,"sessions":{"` + sid + `":{"instance_id":"` + tc.iid + `","cell":"` + tc.cellName + `","harness":"` + tc.harness + `","proxy_kind":"mcp-attach","comes_back_after_restart":true,"seq":1}}}`
			if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindDoc), 0o600); err != nil {
				t.Fatal(err)
			}
			ccattach.StopMarkInDir(attachDir, tc.iid, true)

			// Seed host-manifest entry and durable MCP inbox file.
			if err := orchestrator.UpsertHostManifestTarget("", orchestrator.HostManifestTarget{
				InstanceID: tc.iid,
				CellName:   tc.cellName,
				Harness:    tc.harness,
			}); err != nil {
				t.Fatalf("UpsertHostManifestTarget: %v", err)
			}
			inboxDir := proxy.MCPInboxDir(cli.StateHome())
			inbox, err := proxy.NewMCPInbox(inboxDir, tc.iid)
			if err != nil {
				t.Fatalf("NewMCPInbox: %v", err)
			}
			if err := inbox.Append(proxy.MCPInboxMessage{MsgID: "msg-1", From: "peer", Body: "hello"}); err != nil {
				t.Fatalf("inbox.Append: %v", err)
			}
			inboxFile := filepath.Join(inboxDir, tc.iid+".json")
			if _, err := os.Stat(inboxFile); err != nil {
				t.Fatalf("expected inbox file seeded: %v", err)
			}

			var out, errBuf bytes.Buffer
			rc, err := MeshCellForget(cli.Streams{Out: &out, Err: &errBuf}, []string{tc.cellName})
			if err != nil || rc != 0 {
				t.Fatalf("MeshCellForget(%q): rc=%d err=%v out=%q errOut=%q", tc.cellName, rc, err, out.String(), errBuf.String())
			}

			// 1. Binding removed from bindings.json.
			if b := ccattach.ReadBindings(attachDir); b != nil && len(b.Sessions) != 0 {
				t.Fatalf("expected bindings purged for %s, got %+v", sid, b.Sessions)
			}
			// 2. Forgotten tombstone recorded for the harness session prefix.
			if _, ok := ccattach.LookupForgotten(attachDir, sid); !ok {
				t.Fatalf("expected forgotten tombstone recorded for %s", sid)
			}
			// 3. Stopped sentinel cleared.
			if ccattach.StoppedInDir(attachDir, tc.iid) {
				t.Fatalf("expected stopped sentinel cleared for %s", tc.iid)
			}
			// 4. Durable MCP inbox purged.
			if _, err := os.Stat(inboxFile); !os.IsNotExist(err) {
				t.Fatalf("expected MCP inbox file %s purged, err=%v", inboxFile, err)
			}
			// 5. Host manifest entry removed.
			hm, err := orchestrator.LoadHostManifest("")
			if err != nil {
				t.Fatalf("LoadHostManifest: %v", err)
			}
			if len(hm.Targets) != 0 {
				t.Fatalf("expected host manifest entry removed, got %+v", hm.Targets)
			}
		})
	}
}

// Regression test (PR #3590 review blocker): MeshCellForget MUST run PurgeMCPInbox BEFORE
// clearing the `stopped` sentinel, and MUST fail closed (leave `stopped` intact) whenever
// any of UnbindForgottenCellInDir, RemoveHostManifestTargetByInstanceID, or PurgeMCPInbox fails.
func TestMeshCellForgetPurgesInboxBeforeClearingStoppedAndFailsClosedOnError(t *testing.T) {
	seedCell := func(t *testing.T, cellName, iid string) string {
		t.Helper()
		root := t.TempDir()
		for _, k := range []string{"HOME", "USERPROFILE", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "LOCALAPPDATA", "APPDATA"} {
			d := filepath.Join(root, strings.ToLower(k))
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv(k, d)
		}
		const meshID = "msh_0123456789abcdef0123456789abcdef"
		keyDir := filepath.Join(cli.CellsRoot(), meshID)
		if err := pf.MkdirAllPrivate(keyDir); err != nil {
			t.Fatal(err)
		}
		keyPath := filepath.Join(keyDir, cellName+".key")
		sidecarPath := filepath.Join(keyDir, cellName+".json")
		if err := cli.WritePrivate(keyPath, []byte("ge_read_"+strings.Repeat("k", 40)+"\n")); err != nil {
			t.Fatal(err)
		}
		sidecar := `{"name":"` + cellName + `","scopes":["mesh:join"],"meshes":["` + meshID + `"],"instance_id":"` + iid + `","cells":["` + iid + `"],"mesh_name":"Team"}`
		if err := cli.WritePrivate(sidecarPath, []byte(sidecar+"\n")); err != nil {
			t.Fatal(err)
		}
		if err := cli.SaveCellsList(cli.CellList{Cells: []cli.Cell{{
			StoredCell: cli.StoredCell{
				Name:        cellName,
				InstanceID:  iid,
				MeshID:      meshID,
				MeshName:    "Team",
				HasMeshName: true,
				Key:         keyPath,
			},
		}}}); err != nil {
			t.Fatal(err)
		}
		attachDir, err := ccattach.Dir()
		if err != nil {
			t.Fatal(err)
		}
		sid := "cursor-" + iid
		bindDoc := `{"v":1,"seq":1,"sessions":{"` + sid + `":{"instance_id":"` + iid + `","cell":"` + cellName + `","harness":"cursor","proxy_kind":"mcp-attach","comes_back_after_restart":true,"seq":1}}}`
		if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindDoc), 0o600); err != nil {
			t.Fatal(err)
		}
		ccattach.StopMarkInDir(attachDir, iid, true)
		inbox, err := proxy.NewMCPInbox(proxy.MCPInboxDir(cli.StateHome()), iid)
		if err != nil {
			t.Fatal(err)
		}
		if err := inbox.Append(proxy.MCPInboxMessage{MsgID: "msg-order-1", From: "peer", Body: "hi"}); err != nil {
			t.Fatal(err)
		}
		return attachDir
	}

	t.Run("ordering_purge_inbox_before_clear_stopped", func(t *testing.T) {
		const iid = "ins_fgorder0001"
		attachDir := seedCell(t, "fgorder", iid)

		origUnbind := forgetUnbindFunc
		origManifest := forgetRemoveManifestFunc
		origInbox := forgetPurgeMCPInboxFunc
		origClear := forgetClearStopMarkFunc
		t.Cleanup(func() {
			forgetUnbindFunc = origUnbind
			forgetRemoveManifestFunc = origManifest
			forgetPurgeMCPInboxFunc = origInbox
			forgetClearStopMarkFunc = origClear
		})

		var order []string
		stoppedDuringInboxPurge := false
		forgetUnbindFunc = func(dir, id, name string) ([]string, error) {
			order = append(order, "unbind")
			return origUnbind(dir, id, name)
		}
		forgetRemoveManifestFunc = func(path, id string) (bool, error) {
			order = append(order, "manifest")
			return origManifest(path, id)
		}
		forgetPurgeMCPInboxFunc = func(stateDir, id string) (proxy.PurgedInbox, error) {
			order = append(order, "purge_inbox")
			stoppedDuringInboxPurge = ccattach.StoppedInDir(attachDir, id)
			return origInbox(stateDir, id)
		}
		forgetClearStopMarkFunc = func(dir, id string) {
			order = append(order, "clear_stopped")
			origClear(dir, id)
		}

		var out, errBuf bytes.Buffer
		rc, err := MeshCellForget(cli.Streams{Out: &out, Err: &errBuf}, []string{"fgorder"})
		if err != nil || rc != 0 {
			t.Fatalf("MeshCellForget: rc=%d err=%v stderr=%q", rc, err, errBuf.String())
		}
		wantOrder := []string{"unbind", "manifest", "purge_inbox", "clear_stopped"}
		if !reflect.DeepEqual(order, wantOrder) {
			t.Fatalf("cleanup order = %v, want %v", order, wantOrder)
		}
		if !stoppedDuringInboxPurge {
			t.Fatal("stopped sentinel was cleared BEFORE PurgeMCPInbox ran")
		}
		if ccattach.StoppedInDir(attachDir, iid) {
			t.Fatal("expected stopped sentinel cleared after all 3 cleanup steps succeeded")
		}
	})

	failCases := []struct {
		name     string
		failStep string
		cellName string
		iid      string
	}{
		{"unbind_error_keeps_stopped", "unbind", "fgunbinderr", "ins_fgunbind01"},
		{"manifest_error_keeps_stopped", "manifest", "fgmanifesterr", "ins_fgmanif02"},
		{"inbox_error_keeps_stopped", "inbox", "fginboxerr", "ins_fginbox03"},
	}
	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			attachDir := seedCell(t, tc.cellName, tc.iid)

			origUnbind := forgetUnbindFunc
			origManifest := forgetRemoveManifestFunc
			origInbox := forgetPurgeMCPInboxFunc
			t.Cleanup(func() {
				forgetUnbindFunc = origUnbind
				forgetRemoveManifestFunc = origManifest
				forgetPurgeMCPInboxFunc = origInbox
			})

			switch tc.failStep {
			case "unbind":
				forgetUnbindFunc = func(_, _, _ string) ([]string, error) { return nil, errors.New("injected unbind error") }
			case "manifest":
				forgetRemoveManifestFunc = func(_, _ string) (bool, error) { return false, errors.New("injected manifest error") }
			case "inbox":
				forgetPurgeMCPInboxFunc = func(_, _ string) (proxy.PurgedInbox, error) {
					return proxy.PurgedInbox{}, errors.New("injected inbox error")
				}
			}

			var out, errBuf bytes.Buffer
			rc, err := MeshCellForget(cli.Streams{Out: &out, Err: &errBuf}, []string{tc.cellName})
			if err != nil || rc != 0 {
				t.Fatalf("MeshCellForget: rc=%d err=%v stderr=%q", rc, err, errBuf.String())
			}
			if !ccattach.StoppedInDir(attachDir, tc.iid) {
				t.Fatalf("fail-closed violation (%s): stopped sentinel was cleared despite cleanup error", tc.failStep)
			}
		})
	}

	t.Run("real_corrupt_host_manifest_keeps_stopped", func(t *testing.T) {
		const iid = "ins_fgcorrupt04"
		attachDir := seedCell(t, "fgcorrupt", iid)
		mp := orchestrator.DefaultHostManifestPath()
		if err := pf.MkdirAllPrivate(filepath.Dir(mp)); err != nil {
			t.Fatal(err)
		}
		if err := cli.WritePrivate(mp, []byte("{corrupt-json")); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		rc, err := MeshCellForget(cli.Streams{Out: &out, Err: &errBuf}, []string{"fgcorrupt"})
		if err != nil || rc != 0 {
			t.Fatalf("MeshCellForget: rc=%d err=%v stderr=%q", rc, err, errBuf.String())
		}
		if !ccattach.StoppedInDir(attachDir, iid) {
			t.Fatal("fail-closed violation: stopped sentinel was cleared despite corrupt host-manifest.json error")
		}
	})
}

func TestForgetSaysWhatBecameOfTheKeptMessages(t *testing.T) {
	for _, c := range []struct {
		got  proxy.PurgedInbox
		err  error
		want string
	}{
		{proxy.PurgedInbox{}, nil, ""},
		{proxy.PurgedInbox{Messages: 1}, nil, "1 message that was still waiting for it was deleted too."},
		{proxy.PurgedInbox{Messages: 2, More: true}, nil, "2 messages that were still waiting for it were deleted too."},
		{proxy.PurgedInbox{Unread: 1}, nil, "1 message that its chat hadn't read yet was deleted too."},
		{proxy.PurgedInbox{Unread: 3}, nil, "3 messages that its chat hadn't read yet were deleted too."},
		{proxy.PurgedInbox{More: true}, nil, "Messages that were still waiting for it may have been deleted too."},
		{proxy.PurgedInbox{}, errors.New("x"), ""},
		{proxy.PurgedInbox{TextsLeft: "/x/i.json.bad", Messages: 2, More: true}, errors.New("x"), "Messages that were waiting for it are still on this computer: a4sx couldn't delete /x/i.json.bad. To delete them, run `a4sx cell undeploy alpha`."},
		{proxy.PurgedInbox{TextsLeft: "/x/i.json.lock"}, proxy.ErrMCPInboxInUse, "Messages waiting for it are still on this computer, because a4sx is still running for this cell. To delete them, close its chat or stop it, then run `a4sx cell undeploy alpha`."},
	} {
		if got := keptText(c.got, c.err, "alpha"); got != c.want {
			t.Errorf("%+v %v: %q", c.got, c.err, got)
		}
	}
}
