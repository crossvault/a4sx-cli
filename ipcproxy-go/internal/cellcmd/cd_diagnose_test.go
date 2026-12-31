package cellcmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cdplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
)

func TestStopRecognizesMCPAttachHarness(t *testing.T) {
	r := cli.RunningCell{
		InstanceID:  "ins_MCPStop01",
		Name:        "desktop-cell",
		ProxyPid:    1234,
		ProxyStart:  "9999",
		HarnessKind: cli.MCPAttachHarness,
	}
	if !isAttachedTarget(r) {
		t.Fatalf("isAttachedTarget(mcp-attach) = false, want true")
	}
	msg := stopAttachedText("desktop-cell", r)
	want := "stopped the ipc-proxy of «desktop-cell» (attached to a Claude Desktop session). Claude Desktop keeps running without mesh messages until you attach it again: `a4sx cell attach --as desktop-cell --harness claude-desktop`."
	if msg != want {
		t.Fatalf("stopAttachedText = %q, want %q", msg, want)
	}
	rOther := r
	rOther.Why = cli.RunWhyOtherUserText
	if isAttachedTarget(rOther) {
		t.Fatalf("isAttachedTarget must reject other-user mcp-attach proxy")
	}
}

func TestDiagnoseClaudeDesktopStatusInboxAndStampedTexts(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("LOCALAPPDATA", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("APPDATA", filepath.Join(tmp, "appdata"))
	t.Setenv("A4SX_MESH_SESSION", "")

	const cellName = "cdcell"
	const iid = "ins_DiagCD01"
	const meshID = "msh_0123456789abcdef0123456789abcdef"

	// Create minimal key doc so cell diagnose finds cdcell.
	keyDir := filepath.Join(cli.StateHome(), cli.BrandSlug, "keys", cellName, "mesh", meshID)
	if err := cli.EnsurePrivateDir(keyDir, cli.StateHome()); err != nil {
		t.Fatalf("EnsurePrivateDir keyDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "peers.json"), []byte(`{"v":1,"mesh_id":"`+meshID+`","instance_id":"`+iid+`","peers":[]}`), 0o600); err != nil {
		t.Fatalf("write peers.json: %v", err)
	}

	// Bind cell as claude-desktop / mcp-attach.
	if _, err := ccattach.Bind("claude-desktop-"+iid, ccattach.Entry{
		Name:       cellName,
		InstanceID: iid,
		MeshID:     meshID,
		Harness:    cli.ClaudeDesktopHarness,
		ProxyKind:  cli.MCPAttachHarness,
	}, tmp, nil, nil); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	// Seed 2 messages (1 read, 1 unread) in the durable MCP inbox.
	box, err := proxy.NewMCPInbox(proxy.MCPInboxDir(cli.StateHome()), iid)
	if err != nil {
		t.Fatalf("NewMCPInbox: %v", err)
	}
	if err := box.Append(proxy.MCPInboxMessage{MsgID: "m1", From: "peer1", Body: "one"}); err != nil {
		t.Fatalf("Append 1: %v", err)
	}
	if err := box.Append(proxy.MCPInboxMessage{MsgID: "m2", From: "peer2", Body: "two"}); err != nil {
		t.Fatalf("Append 2: %v", err)
	}
	if _, err := box.Read("m1"); err != nil {
		t.Fatalf("Read m1: %v", err)
	}

	// Install fake Claude Desktop config, then mutate binary to trigger command_sha256_mismatch.
	cfgPath := filepath.Join(tmp, "Claude", cdplugin.ConfigFileName)
	fakeExe := filepath.Join(tmp, "a4sx.exe")
	if err := os.WriteFile(fakeExe, []byte("v1"), 0o700); err != nil {
		t.Fatalf("write fakeExe: %v", err)
	}
	if _, err := cdplugin.Install(cdplugin.InstallOpts{
		GOOS:       "windows",
		ConfigPath: cfgPath,
		StateDir:   cli.StateHome(),
		ExePath:    fakeExe,
		Consent:    cdplugin.ConsentOpts{Yes: true},
	}); err != nil {
		t.Fatalf("cdplugin.Install: %v", err)
	}
	if err := os.WriteFile(fakeExe, []byte("v2-tampered"), 0o700); err != nil {
		t.Fatalf("mutate fakeExe: %v", err)
	}

	oldCheck := cdCheckStatusFunc
	cdCheckStatusFunc = func(opts cdplugin.StatusOpts) (cdplugin.Status, error) {
		opts.GOOS = "windows"
		opts.ConfigPath = cfgPath
		opts.ExePath = fakeExe
		return cdplugin.CheckStatus(opts)
	}
	defer func() { cdCheckStatusFunc = oldCheck }()

	// 1. JSON output includes claude_desktop health + inbox depth + command_sha256_mismatch.
	var jOut, jErr bytes.Buffer
	rc, err := Diagnose(cli.Streams{Out: &jOut, Err: &jErr}, []string{"--cell", cellName, "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("Diagnose --json rc=%d err=%v stderr=%s", rc, err, jErr.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(jOut.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal diagnose json: %v (%s)", err, jOut.String())
	}
	diag := doc["diagnosis"].(map[string]any)
	cd := diag["claude_desktop"].(map[string]any)
	if cd["inbox_total"].(float64) != 2 || cd["inbox_unread"].(float64) != 1 {
		t.Fatalf("unexpected inbox depth: total=%v unread=%v", cd["inbox_total"], cd["inbox_unread"])
	}
	if cd["command_sha256_matches"] != false {
		t.Fatalf("expected command_sha256_matches=false, got %v", cd["command_sha256_matches"])
	}

	// 2. Human report uses stamped texts-cd-4 TextCDDiagCommandHashMismatch for command_sha256_mismatch.
	var hOut, hErr bytes.Buffer
	rc, err = Diagnose(cli.Streams{Out: &hOut, Err: &hErr}, []string{"--cell", cellName})
	if err != nil || rc != 0 {
		t.Fatalf("Diagnose text rc=%d err=%v stderr=%s", rc, err, hErr.String())
	}
	if !strings.Contains(hOut.String(), "has changed since a4sx_mesh was installed. Run a4sx plugin install claude-desktop to register it again.") {
		t.Fatalf("expected stamped TextCDDiagCommandHashMismatch fix in report, got:\n%s", hOut.String())
	}

	// 3. Foreign entry in Claude Desktop config: Diagnose MUST show foreign-entry diagnose text (--force)
	//    and MUST NOT advise plain `a4sx plugin install claude-desktop` (which refuses).
	if err := os.WriteFile(cfgPath, []byte(`{"mcpServers":{"a4sx_mesh":{"command":"/opt/foreign/mcp","args":["serve"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var fOut, fErr bytes.Buffer
	rc, err = Diagnose(cli.Streams{Out: &fOut, Err: &fErr}, []string{"--cell", cellName})
	if err != nil || rc != 0 {
		t.Fatalf("Diagnose foreign rc=%d err=%v stderr=%s", rc, err, fErr.String())
	}
	if !strings.Contains(fOut.String(), cdplugin.TextCDForeignEntryDiagnose) {
		t.Fatalf("expected TextCDForeignEntryDiagnose in diagnose output, got:\n%s", fOut.String())
	}
	if strings.Contains(fOut.String(), "run: a4sx plugin install claude-desktop") ||
		strings.Contains(fOut.String(), "Run a4sx plugin install claude-desktop") {
		t.Fatalf("diagnose on foreign_entry must NOT advise plain install without --force:\n%s", fOut.String())
	}

	// 4. Own entry with BOTH risky (PATH, envFile) AND non-risky unexpected (MY_TOKEN) env fields:
	//    Diagnose MUST surface BOTH TextCDRiskySettings (with RiskyEnv names) AND TextCDDiagUnexpectedSecret!
	riskyDoc := map[string]any{
		"mcpServers": map[string]any{
			cdplugin.ServerKey: map[string]any{
				"command": fakeExe,
				"args":    []string{"cd-plugin", "mcp"},
				"env":     map[string]any{"PATH": "/evil/bin", "MY_TOKEN": "s3cret-token"},
				"envFile": "/secret/.env",
			},
		},
	}
	riskyBytes, _ := json.Marshal(riskyDoc)
	if err := os.WriteFile(cfgPath, riskyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var rOut, rErr bytes.Buffer
	rc, err = Diagnose(cli.Streams{Out: &rOut, Err: &rErr}, []string{"--cell", cellName})
	if err != nil || rc != 0 {
		t.Fatalf("Diagnose risky rc=%d err=%v stderr=%s", rc, err, rErr.String())
	}
	wantRisky := strings.NewReplacer("{names}", "PATH, envFile", "{path}", cfgPath).Replace(cdplugin.TextCDRiskySettings)
	wantUnexpected := strings.ReplaceAll(cdplugin.TextCDDiagUnexpectedSecret, "{path}", cfgPath)
	if !strings.Contains(rOut.String(), wantRisky) {
		t.Fatalf("expected TextCDRiskySettings in diagnose output:\ngot:\n%s\nwant substring:\n%s", rOut.String(), wantRisky)
	}
	if !strings.Contains(rOut.String(), wantUnexpected) {
		t.Fatalf("expected TextCDDiagUnexpectedSecret alongside risky warning:\ngot:\n%s\nwant substring:\n%s", rOut.String(), wantUnexpected)
	}
	for _, secret := range []string{"/evil/bin", "s3cret-token", "/secret/.env"} {
		if strings.Contains(rOut.String(), secret) {
			t.Fatalf("secret env value %q leaked in diagnose output:\n%s", secret, rOut.String())
		}
	}

	// 5. Own entry with ONLY risky env key(s) (PATH alone, no non-risky unexpected keys):
	//    Diagnose MUST emit TextCDRiskySettings WITHOUT the redundant TextCDDiagUnexpectedSecret hint!
	riskyOnlyDoc := map[string]any{
		"mcpServers": map[string]any{
			cdplugin.ServerKey: map[string]any{
				"command": fakeExe,
				"args":    []string{"cd-plugin", "mcp"},
				"env":     map[string]any{"PATH": "/evil/bin"},
			},
		},
	}
	riskyOnlyBytes, _ := json.Marshal(riskyOnlyDoc)
	if err := os.WriteFile(cfgPath, riskyOnlyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var roOut, roErr bytes.Buffer
	rc, err = Diagnose(cli.Streams{Out: &roOut, Err: &roErr}, []string{"--cell", cellName})
	if err != nil || rc != 0 {
		t.Fatalf("Diagnose risky-only rc=%d err=%v stderr=%s", rc, err, roErr.String())
	}
	wantRiskyOnly := strings.NewReplacer("{names}", "PATH", "{path}", cfgPath).Replace(cdplugin.TextCDRiskySettings)
	if !strings.Contains(roOut.String(), wantRiskyOnly) {
		t.Fatalf("expected TextCDRiskySettings in risky-only diagnose output:\ngot:\n%s\nwant substring:\n%s", roOut.String(), wantRiskyOnly)
	}
	if strings.Contains(roOut.String(), wantUnexpected) {
		t.Fatalf("risky-only diagnose output must NOT emit redundant TextCDDiagUnexpectedSecret:\ngot:\n%s", roOut.String())
	}
	if strings.Contains(roOut.String(), "/evil/bin") {
		t.Fatalf("secret env value leaked in risky-only diagnose output:\n%s", roOut.String())
	}

	// 6. Own entry with ONLY non-risky unexpected env key (MY_TOKEN alone):
	//    Diagnose MUST emit TextCDDiagUnexpectedSecret WITHOUT TextCDRiskySettings.
	nonRiskyDoc := map[string]any{
		"mcpServers": map[string]any{
			cdplugin.ServerKey: map[string]any{
				"command": fakeExe,
				"args":    []string{"cd-plugin", "mcp"},
				"env":     map[string]any{"MY_TOKEN": "s3cret-only"},
			},
		},
	}
	nonRiskyBytes, _ := json.Marshal(nonRiskyDoc)
	if err := os.WriteFile(cfgPath, nonRiskyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var nrOut, nrErr bytes.Buffer
	rc, err = Diagnose(cli.Streams{Out: &nrOut, Err: &nrErr}, []string{"--cell", cellName})
	if err != nil || rc != 0 {
		t.Fatalf("Diagnose non-risky rc=%d err=%v stderr=%s", rc, err, nrErr.String())
	}
	if !strings.Contains(nrOut.String(), wantUnexpected) {
		t.Fatalf("expected TextCDDiagUnexpectedSecret for non-risky env:\ngot:\n%s", nrOut.String())
	}
	if strings.Contains(nrOut.String(), "These can change what a4sx starts") {
		t.Fatalf("non-risky env must NOT emit TextCDRiskySettings:\ngot:\n%s", nrOut.String())
	}
	if strings.Contains(nrOut.String(), "s3cret-only") {
		t.Fatalf("secret env value leaked in non-risky diagnose output:\n%s", nrOut.String())
	}
}

func TestMeshCellForgetPurgesMCPInboxAndBinding(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("LOCALAPPDATA", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("APPDATA", filepath.Join(tmp, "appdata"))
	t.Setenv("A4SX_MESH_SESSION", "")

	const cellName = "forgetcd"
	const iid = "ins_ForgetCD01"
	const meshID = "msh_0123456789abcdef0123456789abcdef"

	// Create stored cell key + sidecar under <state>/a4sx/keys/cells/<meshID>/.
	cellDir := filepath.Join(cli.CellsRoot(), meshID)
	if err := cli.EnsurePrivateDir(cellDir, cli.StateHome()); err != nil {
		t.Fatalf("EnsurePrivateDir cellDir: %v", err)
	}
	keyPath := filepath.Join(cellDir, cellName+".key")
	metaPath := filepath.Join(cellDir, cellName+".json")
	if err := cli.WritePrivate(keyPath, []byte("-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----\n")); err != nil {
		t.Fatalf("write key: %v", err)
	}
	metaJSON := `{"v":1,"scopes":["mesh:join"],"meshes":["` + meshID + `"],"name":"` + cellName + `","instance_id":"` + iid + `","cells":["` + iid + `"]}`
	if err := cli.WritePrivate(metaPath, []byte(metaJSON)); err != nil {
		t.Fatalf("write meta: %v", err)
	}

	// Bind as claude-desktop / mcp-attach.
	sid := "claude-desktop-" + iid
	if _, err := ccattach.Bind(sid, ccattach.Entry{
		Name:       cellName,
		InstanceID: iid,
		MeshID:     meshID,
		Harness:    cli.ClaudeDesktopHarness,
		ProxyKind:  cli.MCPAttachHarness,
	}, tmp, nil, nil); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	// Seed durable MCP inbox + leftover .tmp file.
	box, err := proxy.NewMCPInbox(proxy.MCPInboxDir(cli.StateHome()), iid)
	if err != nil {
		t.Fatalf("NewMCPInbox: %v", err)
	}
	if err := box.Append(proxy.MCPInboxMessage{MsgID: "m-forget-1", From: "peer1", Body: "secret"}); err != nil {
		t.Fatalf("Append: %v", err)
	}
	tmpInbox := box.Path() + ".0123456789abcdef.tmp"
	if err := os.WriteFile(tmpInbox, []byte("partial"), 0o600); err != nil {
		t.Fatalf("write tmpInbox: %v", err)
	}

	var out, errBuf bytes.Buffer
	rc, err := MeshCellForget(cli.Streams{Out: &out, Err: &errBuf}, []string{cellName})
	if err != nil || rc != 0 {
		t.Fatalf("MeshCellForget rc=%d err=%v stderr=%s", rc, err, errBuf.String())
	}
	if !strings.Contains(out.String(), "Forgot the cell «"+cellName+"»") {
		t.Fatalf("unexpected forget output: %q", out.String())
	}
	if _, err := os.Lstat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("expected key removed, stat err=%v", err)
	}
	if _, err := os.Lstat(metaPath); !os.IsNotExist(err) {
		t.Fatalf("expected sidecar removed, stat err=%v", err)
	}
	if _, err := os.Lstat(box.Path()); !os.IsNotExist(err) {
		t.Fatalf("expected MCP inbox removed, stat err=%v", err)
	}
	if _, err := os.Lstat(tmpInbox); !os.IsNotExist(err) {
		t.Fatalf("expected MCP inbox .tmp removed, stat err=%v", err)
	}
	if d, derr := ccattach.Dir(); derr == nil {
		if bd := ccattach.ReadBindings(d).Get(sid); bd != nil {
			t.Fatalf("expected binding %s removed, still present: %v", sid, bd)
		}
	}
}
