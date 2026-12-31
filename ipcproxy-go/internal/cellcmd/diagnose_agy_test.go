package cellcmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func TestDiagnoseAgyErrorEventsAndHealth(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("LOCALAPPDATA", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("APPDATA", filepath.Join(tmp, "appdata"))
	t.Setenv("A4SX_MESH_SESSION", "")

	const cellName = "agycell"
	const iid = "ins_DiagAgy01"
	const meshID = "msh_0123456789abcdef0123456789abcdef"

	// Create minimal key doc + proxy.log containing agy_push_off and agy_trust_notice.
	cellKeyDir := filepath.Join(cli.StateHome(), cli.BrandSlug, "keys", cellName)
	meshKeyDir := filepath.Join(cellKeyDir, "mesh", meshID)
	if err := cli.EnsurePrivateDir(meshKeyDir, cli.StateHome()); err != nil {
		t.Fatalf("EnsurePrivateDir meshKeyDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(meshKeyDir, "peers.json"), []byte(`{"v":1,"mesh_id":"`+meshID+`","instance_id":"`+iid+`","peers":[]}`), 0o600); err != nil {
		t.Fatalf("write peers.json: %v", err)
	}
	// Write attached proxy.log containing agy_push_off and agy_trust_notice.
	attachDir := ccattach.Root()
	proxyLogDir := ccattach.ProxyDirOf(attachDir, iid)
	if err := os.MkdirAll(proxyLogDir, 0o700); err != nil {
		t.Fatalf("mkdir proxyLogDir: %v", err)
	}
	logLines := strings.Join([]string{
		`{"t":1766620860,"ev":"agy_trust_notice","reason":"revocation_offline","path":"/tmp/ls"}`,
		`{"t":1766620920,"ev":"agy_push_off","reason":"wrong_issuer_ca","msg_id":"msg-123"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(proxyLogDir, "proxy.log"), []byte(logLines), 0o600); err != nil {
		t.Fatalf("write proxy.log: %v", err)
	}

	// Bind cell as agy-attach.
	if _, err := ccattach.Bind("conv-agy-1", ccattach.Entry{
		Name:       cellName,
		InstanceID: iid,
		MeshID:     meshID,
		Harness:    cli.AgyAttachHarness,
		ProxyKind:  cli.AgyAttachHarness,
	}, tmp, nil, nil); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	// Seed 2 messages in agyattach.Store under attachDir.
	store := agyattach.NewStore(attachDir, iid)
	if _, err := store.Put(agyattach.StoredMessage{MsgID: "msg-001", From: "peer1", Body: "hello 1"}); err != nil {
		t.Fatalf("store.Put 1: %v", err)
	}
	if _, err := store.Put(agyattach.StoredMessage{MsgID: "msg-002", From: "peer2", Body: "hello 2"}); err != nil {
		t.Fatalf("store.Put 2: %v", err)
	}

	// Start a fake loopback agy-attach /v1/status server and write ProxyState.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/status" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"agy_attach":true,"push_ready":false,"conversation_bound":true,"mesh":"up"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	portStr := strings.TrimPrefix(srv.URL, "http://127.0.0.1:")
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port %q: %v", portStr, err)
	}
	cellsDir := filepath.Join(attachDir, "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatalf("mkdir cellsDir: %v", err)
	}
	procStart, err := pf.ProcStart(os.Getpid())
	if err != nil {
		t.Fatalf("ProcStart: %v", err)
	}
	stateJSON := `{"cell":"` + cellName + `","instance_id":"` + iid + `","agy_attach":true,"push_ready":false,"port":` + strconv.Itoa(port) + `,"token":"` + strings.Repeat("a", 64) + `","pid":` + strconv.Itoa(os.Getpid()) + `,"proc_start":"` + procStart + `"}`
	if err := os.WriteFile(filepath.Join(cellsDir, iid+".json"), []byte(stateJSON), 0o600); err != nil {
		t.Fatalf("write proxy state: %v", err)
	}

	// Install Antigravity plugin and point agyCheckStatusFunc to it.
	fakeExe := filepath.Join(tmp, "bin", "a4sx")
	if err := os.MkdirAll(filepath.Dir(fakeExe), 0o700); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	if err := os.WriteFile(fakeExe, []byte("fake"), 0o700); err != nil {
		t.Fatalf("write fakeExe: %v", err)
	}
	pluginRoot := filepath.Join(tmp, ".gemini", "config", "plugins", "a4sx-mesh")
	if _, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{
		ExePath:    fakeExe,
		HomeDir:    tmp,
		PluginRoot: pluginRoot,
	}); err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}

	oldCheck := agyCheckStatusFunc
	agyCheckStatusFunc = func(opts agyplugin.StatusOpts) (agyplugin.Status, error) {
		opts.HomeDir = tmp
		opts.PluginRoot = pluginRoot
		opts.ExePath = fakeExe
		return agyplugin.CheckStatus(opts)
	}
	defer func() { agyCheckStatusFunc = oldCheck }()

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

	// 1. Verify agy_trust_notice and agy_push_off are included in errors.
	errs, _ := diag["errors"].([]any)
	foundTrust, foundPushOff := false, false
	for _, raw := range errs {
		e, _ := raw.(map[string]any)
		switch e["ev"] {
		case "agy_trust_notice":
			if e["reason"] == "revocation_offline" {
				foundTrust = true
			}
		case "agy_push_off":
			if e["reason"] == "wrong_issuer_ca" && e["msg_id"] == "msg-123" {
				foundPushOff = true
			}
		}
	}
	if !foundTrust {
		t.Fatalf("expected agy_trust_notice in diagnosis.errors, got %v", errs)
	}
	if !foundPushOff {
		t.Fatalf("expected agy_push_off in diagnosis.errors, got %v", errs)
	}

	// 2. Verify antigravity diagnostic section.
	agy, ok := diag["antigravity"].(map[string]any)
	if !ok {
		t.Fatalf("expected diagnosis.antigravity object, got %#v", diag["antigravity"])
	}
	if agy["plugin_dir_exists"] != true || agy["hooks_registered"] != true || agy["mcp_entry_present"] != true || agy["files_digest_match"] != true {
		t.Fatalf("unexpected plugin health fields: %#v", agy)
	}
	if agy["push_ready"] != false {
		t.Fatalf("expected push_ready=false, got %#v", agy["push_ready"])
	}
	if agy["conversation_bound"] != true {
		t.Fatalf("expected conversation_bound=true, got %#v", agy["conversation_bound"])
	}
	if agy["last_push_off_reason"] != "wrong_issuer_ca" {
		t.Fatalf("expected last_push_off_reason=wrong_issuer_ca, got %#v", agy["last_push_off_reason"])
	}
	if agy["store_messages"].(float64) != 2 {
		t.Fatalf("expected store_messages=2, got %#v", agy["store_messages"])
	}
	if issues, _ := agy["issues"].([]any); len(issues) != 0 {
		t.Fatalf("expected 0 plugin issues, got %#v", issues)
	}
}

func TestDiagnoseNonAgyCellOmitsAntigravitySection(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("LOCALAPPDATA", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("APPDATA", filepath.Join(tmp, "appdata"))
	t.Setenv("A4SX_MESH_SESSION", "")

	const cellName = "cccell"
	const iid = "ins_DiagCC01"
	const meshID = "msh_0123456789abcdef0123456789abcdef"

	meshKeyDir := filepath.Join(cli.StateHome(), cli.BrandSlug, "keys", cellName, "mesh", meshID)
	if err := cli.EnsurePrivateDir(meshKeyDir, cli.StateHome()); err != nil {
		t.Fatalf("EnsurePrivateDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(meshKeyDir, "peers.json"), []byte(`{"v":1,"mesh_id":"`+meshID+`","instance_id":"`+iid+`","peers":[]}`), 0o600); err != nil {
		t.Fatalf("write peers.json: %v", err)
	}

	called := false
	oldCheck := agyCheckStatusFunc
	agyCheckStatusFunc = func(opts agyplugin.StatusOpts) (agyplugin.Status, error) {
		called = true
		return agyplugin.Status{}, nil
	}
	defer func() { agyCheckStatusFunc = oldCheck }()

	var jOut, jErr bytes.Buffer
	rc, err := Diagnose(cli.Streams{Out: &jOut, Err: &jErr}, []string{"--cell", cellName, "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("Diagnose --json rc=%d err=%v stderr=%s", rc, err, jErr.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(jOut.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	diag := doc["diagnosis"].(map[string]any)
	if _, exists := diag["antigravity"]; exists {
		t.Fatalf("non-agy cell must not have diagnosis.antigravity, got %#v", diag["antigravity"])
	}
	if called {
		t.Fatalf("agyCheckStatusFunc must not be called for non-agy cell")
	}
}
